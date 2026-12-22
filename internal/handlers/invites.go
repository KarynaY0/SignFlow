package handlers

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/auth"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/email"
)

// signerLinkTTL is how long an emailed signing link stays valid.
const signerLinkTTL = 30 * 24 * time.Hour

const (
	msgNoValidEmails = "Enter at least one valid email address."
	msgNotDraft      = "Signers can only be invited while the document is a draft."
	maxInviteEmails  = 50
)

type invite struct{ email, link string }

// InviteSigners (POST /documents/{id}/invite) creates one signer per address
// and moves the document draft -> sent, ALL in one transaction, then emails
// the links. A signer is not a user: the emailed token IS the authorization.
func (h *Handlers) InviteSigners(w http.ResponseWriter, r *http.Request) {
	user := mustUser(r)

	id, ok := parseUUID(chiURLParam(r, "id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	doc, err := h.Queries.GetDocumentForUser(ctx, db.GetDocumentForUserParams{ID: id, UserID: user.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if doc.Status != "draft" { // friendly pre-check; MarkDocumentSent's SQL is the enforcement
		http.Error(w, msgNotDraft, http.StatusUnprocessableEntity)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	emails := parseEmails(r.PostFormValue("emails"))
	if len(emails) == 0 {
		h.renderDocumentDetail(w, r, doc, msgNoValidEmails)
		return
	}
	if len(emails) > maxInviteEmails {
		h.renderDocumentDetail(w, r, doc, fmt.Sprintf("You can invite at most %d people at once.", maxInviteEmails))
		return
	}

	invites, err := h.createInvites(ctx, doc, user, emails)
	if isUniqueViolation(err) { // same email already on this document
		h.renderDocumentDetail(w, r, doc, "One of those addresses has already been invited.")
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	// Only AFTER commit: a mail failure must never undo or block the invite.
	for _, inv := range invites {
		msg := inviteMessage(inv, doc.Filename)
		if err := h.Mailer.Send(ctx, msg); err != nil {
			h.Log.Error("send signer invite", "document", uuidString(doc.ID), "to", inv.email, "err", err)
		}
	}

	h.Log.Info("document sent for signature", "id", uuidString(doc.ID), "signers", len(invites))
	http.Redirect(w, r, "/documents/"+uuidString(doc.ID), http.StatusSeeOther)
}

// createInvites writes every signer, flips the document to 'sent' and writes
// the 'sent' audit event atomically. Any failure rolls everything back: no
// signers persisted, document stays draft, no audit row.
func (h *Handlers) createInvites(ctx context.Context, doc db.Document, owner db.User, emails []string) ([]invite, error) {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background()) // safety net; no-op after Commit
	q := h.Queries.WithTx(tx)

	expires := pgtype.Timestamptz{Time: time.Now().Add(signerLinkTTL).UTC(), Valid: true}
	invites := make([]invite, 0, len(emails))
	for _, addr := range emails {
		raw, hash, err := auth.GenerateToken()
		if err != nil {
			return nil, err
		}
		if _, err := q.CreateSigner(ctx, db.CreateSignerParams{
			DocumentID: doc.ID,
			Email:      addr,
			TokenHash:  hash, // the raw token exists only in the emailed link
			ExpiresAt:  expires,
		}); err != nil {
			return nil, err
		}
		invites = append(invites, invite{email: addr, link: h.Cfg.BaseURL + "/sign/" + raw})
	}
	// Access-scoped (uploader or team member) AND draft-guarded in SQL; ErrNoRows aborts the whole thing.
	if _, err := q.MarkDocumentSent(ctx, db.MarkDocumentSentParams{ID: doc.ID, UserID: owner.ID}); err != nil {
		return nil, err
	}
	if err := h.audit(ctx, q, doc.ID, evtSent, msgSent(len(invites)), actorUser(owner)); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return invites, nil
}

func inviteMessage(inv invite, filename string) email.Message {
	return email.Message{
		To:      inv.email,
		Subject: `Please sign "` + filename + `"`,
		Text: fmt.Sprintf("You've been invited to sign \"%s\" on SignFlow.\n\n"+
			"Open your signing link (valid 30 days):\n%s\n", filename, inv.link),
		HTML: fmt.Sprintf("<p>You've been invited to sign <strong>%s</strong>.</p>"+
			"<p><a href=\"%s\">Open your signing link</a> (valid 30 days).</p>",
			html.EscapeString(filename), html.EscapeString(inv.link)),
	}
}

// parseEmails splits free text on newlines, commas, semicolons and whitespace,
// normalizes each entry, and drops empties, duplicates and invalid addresses.
// Input order is preserved.
func parseEmails(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case '\n', '\r', ',', ';', ' ', '\t':
			return true
		}
		return false
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		e := normalizeEmail(p)
		if e == "" || !validEmail(e) {
			continue
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	return out
}
