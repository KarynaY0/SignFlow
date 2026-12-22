package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/KarynaY0/SignFlow/internal/auth"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// Public signing flow (lessons 11 and 15).
//
// Signers have no account. The emailed token IS the whole authorization: the
// routes sit OUTSIDE the auth group, no request carries a document id, and the
// token resolves exactly one signer row, which resolves its one document.
//
// What a signature is here: a typed name, a server timestamp and the SHA-256 of
// the document bytes recomputed at signing time. It is tamper-EVIDENT, nothing
// more. The app records evidence; it does not prevent. A tampered document can
// still be signed (the red banner is shown and the altered hash is recorded).

const (
	minNameRunes     = 2
	maxNameRunes     = 200
	maxReasonRunes   = 500
	maxTokenLen      = 128 // real tokens are 43 chars; reject absurd input before hashing
	msgNameRequired  = "Please type your full name (at least 2 characters)."
	msgNameTooLong   = "That name is too long."
	msgReasonNeeded  = "Please give a reason for declining."
	msgReasonTooLong = "That reason is too long (500 characters at most)."
	msgFileMissing   = "The document file is unavailable right now, so it can't be signed. Please contact the sender."
)

// resolveSigner turns the URL token into (signer, document). An unknown token
// renders SignInvalid with HTTP 404 and returns ok=false.
func (h *Handlers) resolveSigner(w http.ResponseWriter, r *http.Request) (signer db.Signer, doc db.Document, ok bool) {
	setSignerHeaders(w)
	token := chiURLParam(r, "token")
	if token == "" || len(token) > maxTokenLen {
		h.signInvalid(w, r)
		return
	}
	signer, err := h.Queries.GetSignerByToken(r.Context(), auth.HashToken(token))
	if errors.Is(err, pgx.ErrNoRows) {
		h.signInvalid(w, r)
		return db.Signer{}, db.Document{}, false
	}
	if err != nil {
		h.serverError(w, r, err)
		return db.Signer{}, db.Document{}, false
	}
	doc, err = h.Queries.GetDocument(r.Context(), signer.DocumentID)
	if errors.Is(err, pgx.ErrNoRows) {
		h.signInvalid(w, r)
		return db.Signer{}, db.Document{}, false
	}
	if err != nil {
		h.serverError(w, r, err)
		return db.Signer{}, db.Document{}, false
	}
	return signer, doc, true
}

func (h *Handlers) signInvalid(w http.ResponseWriter, r *http.Request) {
	render(w, r, http.StatusNotFound, web.SignInvalid(h.nav(r)))
}

// setSignerHeaders keeps the secret link out of caches and Referer headers.
func setSignerHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func signerExpired(s db.Signer) bool { return !s.ExpiresAt.Time.After(time.Now()) }

// canAct: the signer may still sign or decline. Expiry only matters to someone
// who has not acted yet; a spent link keeps showing its terminal state.
func canAct(s db.Signer, d db.Document) bool {
	return s.Status == "pending" && d.Status == "sent" && !signerExpired(s)
}

// SignPage (GET /sign/{token}) shows the pending form, or the terminal state.
// Viewing is unguarded: a signer can open, close and return indefinitely.
func (h *Handlers) SignPage(w http.ResponseWriter, r *http.Request) {
	signer, doc, ok := h.resolveSigner(w, r)
	if !ok {
		return
	}
	if canAct(signer, doc) {
		// Read-path event: must never fail the page.
		h.auditBestEffort(r.Context(), doc.ID, evtViewed, msgViewed(signer.Email), actorSigner(signer))
	}
	h.renderSigning(w, r, signer, doc, "", http.StatusOK)
}

// SignDownload (GET /sign/{token}/download) streams the file to the signer.
func (h *Handlers) SignDownload(w http.ResponseWriter, r *http.Request) {
	signer, doc, ok := h.resolveSigner(w, r)
	if !ok {
		return
	}
	if signer.Status == "pending" && signerExpired(signer) {
		render(w, r, http.StatusGone, web.SignExpired(h.nav(r)))
		return
	}
	h.streamDocument(w, r, doc)
}

// Sign (POST /sign/{token}) records a signature. Order matters:
//  1. resolve the token (404 if unknown)
//  2. expired + still pending -> SignExpired, audit bad_token
//  3. recompute the hash NOW (never trust documents.file_hash)
//  4. one transaction: lock the document, SignSigner (single-use SQL guard),
//     audit signed, and if nobody is left pending, complete the document and
//     audit completed (actor: system) in the SAME transaction
//  5. 0 rows changed = spent token: not an error, show the terminal state
func (h *Handlers) Sign(w http.ResponseWriter, r *http.Request) {
	signer, doc, ok := h.resolveSigner(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if signer.Status == "pending" && signerExpired(signer) {
		h.auditBestEffort(ctx, doc.ID, evtBadToken,
			signer.Email+" tried to sign with an expired link", actorSigner(signer))
		render(w, r, http.StatusGone, web.SignExpired(h.nav(r)))
		return
	}

	// Only someone who can still act needs a valid name; a repeat POST from a
	// spent token falls through to the guarded UPDATE and shows its state.
	var name string
	if canAct(signer, doc) {
		var msg string
		if name, msg = cleanName(r.PostFormValue("name")); msg != "" {
			h.renderSigning(w, r, signer, doc, msg, http.StatusUnprocessableEntity)
			return
		}
	}

	// RECOMPUTE, DON'T TRUST. The hash recorded below is the one computed from
	// the bytes on disk right now, even if it differs from doc.FileHash.
	integ, err := h.checkIntegrity(r, doc)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if integ.Missing && canAct(signer, doc) {
		h.renderSigning(w, r, signer, doc, msgFileMissing, http.StatusConflict)
		return
	}

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background()) // safety net; no-op after Commit
	q := h.Queries.WithTx(tx)

	// Serialize with any concurrent sign/decline on this document and read its
	// status as it is NOW. A document that is no longer 'sent' is closed.
	locked, err := q.LockDocument(ctx, doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	var n int64
	if locked.Status == "sent" {
		n, err = q.SignSigner(ctx, db.SignSignerParams{
			ID: signer.ID, SignedName: &name, SignedDocHash: &integ.CurrentHash,
		})
		if err != nil {
			h.serverError(w, r, err)
			return
		}
	}

	if n == 0 {
		// Spent token (already signed/declined) or closed request. Not an error.
		_ = tx.Rollback(context.Background())
		reason := "repeat-sign attempt"
		if signer.Status == "pending" {
			reason = "attempt to sign a closed request (" + locked.Status + ")"
		}
		h.auditBestEffort(ctx, doc.ID, evtBadToken, signer.Email+": "+reason, actorSigner(signer))
		h.renderFresh(w, r, signer.TokenHash, http.StatusOK)
		return
	}

	if err := h.audit(ctx, q, doc.ID, evtSigned, msgSigned(signer.Email, name, integ.CurrentHash), actorSigner(signer)); err != nil {
		h.serverError(w, r, err)
		return
	}
	remaining, err := q.CountPendingSigners(ctx, doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if remaining == 0 {
		// Completion in the SAME transaction as the last signature, so
		// "signed" and "completed" can never disagree.
		if _, err := q.MarkDocumentCompleted(ctx, doc.ID); err != nil {
			h.serverError(w, r, err)
			return
		}
		if err := h.audit(ctx, q, doc.ID, evtCompleted, msgCompleted, actorSystem()); err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}

	h.Log.Info("document signed",
		"doc", uuidString(doc.ID), "email", signer.Email,
		"hash", hashPrefix(integ.CurrentHash, 12), "remaining", remaining)
	h.renderFresh(w, r, signer.TokenHash, http.StatusOK)
}

// Decline (POST /sign/{token}/decline) is the mirror image of Sign.
//
// RULE (decided and defended): ONE DECLINE ENDS THE WHOLE REQUEST. A document
// that needs everyone's signature cannot be completed once a required signer
// has refused, so the document moves sent -> declined, which is terminal. Other
// still-pending signers then see the request as closed and can no longer sign
// (the sign/decline transactions lock the document row and re-check its
// status, so this holds even under concurrent requests).
//
// A decline is only evidence that this signer refused these exact bytes at
// this time. It is not a legal instrument.
func (h *Handlers) Decline(w http.ResponseWriter, r *http.Request) {
	signer, doc, ok := h.resolveSigner(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if signer.Status == "pending" && signerExpired(signer) {
		h.auditBestEffort(ctx, doc.ID, evtBadToken,
			signer.Email+" tried to decline with an expired link", actorSigner(signer))
		render(w, r, http.StatusGone, web.SignExpired(h.nav(r)))
		return
	}

	var reason string
	if canAct(signer, doc) {
		var msg string
		if reason, msg = cleanReason(r.PostFormValue("reason")); msg != "" {
			h.renderSigning(w, r, signer, doc, msg, http.StatusUnprocessableEntity)
			return
		}
	}

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)

	locked, err := q.LockDocument(ctx, doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	var n int64
	if locked.Status == "sent" {
		n, err = q.DeclineSigner(ctx, db.DeclineSignerParams{ID: signer.ID, DeclineReason: &reason})
		if err != nil {
			h.serverError(w, r, err)
			return
		}
	}

	if n == 0 {
		_ = tx.Rollback(context.Background())
		what := "repeat decline attempt"
		if signer.Status == "pending" {
			what = "attempt to decline a closed request (" + locked.Status + ")"
		}
		h.auditBestEffort(ctx, doc.ID, evtBadToken, signer.Email+": "+what, actorSigner(signer))
		h.renderFresh(w, r, signer.TokenHash, http.StatusOK)
		return
	}

	// The document status change and the audit row commit together or not at all.
	if _, err := q.MarkDocumentDeclined(ctx, doc.ID); err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := h.audit(ctx, q, doc.ID, evtDeclined, msgDeclined(signer.Email, reason), actorSigner(signer)); err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}

	h.Log.Info("document declined", "doc", uuidString(doc.ID), "email", signer.Email)
	h.renderFresh(w, r, signer.TokenHash, http.StatusOK)
}

// renderFresh re-reads the signer and document after a write (or a refused
// write) and renders whatever state they are really in now.
func (h *Handlers) renderFresh(w http.ResponseWriter, r *http.Request, tokenHash string, status int) {
	signer, err := h.Queries.GetSignerByToken(r.Context(), tokenHash)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	doc, err := h.Queries.GetDocument(r.Context(), signer.DocumentID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.renderSigning(w, r, signer, doc, "", status)
}

// renderSigning picks the page for the signer's current state. Every page it
// renders carries the integrity banner (where relevant) and the caveat.
func (h *Handlers) renderSigning(w http.ResponseWriter, r *http.Request, s db.Signer, doc db.Document, errMsg string, formStatus int) {
	integ, err := h.checkIntegrity(r, doc)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	nav := h.nav(r)
	v := signingView(chiURLParam(r, "token"), s, doc, integ)
	switch {
	case s.Status == "signed":
		render(w, r, http.StatusOK, web.SignDone(nav, v))
	case s.Status == "declined":
		render(w, r, http.StatusOK, web.SignDeclined(nav, v))
	case doc.Status != "sent":
		render(w, r, http.StatusOK, web.SignClosed(nav, v, doc.Status))
	case signerExpired(s):
		render(w, r, http.StatusGone, web.SignExpired(nav))
	default:
		render(w, r, formStatus, web.SignForm(nav, v, errMsg))
	}
}

func signingView(token string, s db.Signer, doc db.Document, integ integrity) web.SigningView {
	v := web.SigningView{
		Token:       token,
		SignerEmail: s.Email,
		Filename:    doc.Filename,
		ContentType: doc.ContentType,
		SizeHuman:   humanizeBytes(doc.Size),
		ExpiresAt:   s.ExpiresAt.Time.UTC().Format(timeLayout),
		Integrity:   viewIntegrity(integ),
	}
	if s.SignedName != nil {
		v.SignedName = *s.SignedName
	}
	if s.SignedAt != nil {
		v.SignedAt = s.SignedAt.UTC().Format(timeLayout)
	}
	if s.SignedDocHash != nil {
		v.SignedHash = *s.SignedDocHash
	}
	if s.DeclineReason != nil {
		v.DeclineReason = *s.DeclineReason
	}
	return v
}

// cleanName normalizes a typed name: control characters dropped, runs of
// whitespace collapsed. Returns a user-facing message when it is unusable.
func cleanName(raw string) (string, string) {
	name := collapseSpace(raw)
	n := utf8.RuneCountInString(name)
	switch {
	case n < minNameRunes:
		return "", msgNameRequired
	case n > maxNameRunes:
		return "", msgNameTooLong
	}
	return name, ""
}

// cleanReason is the decline reason, single-line so the frozen audit sentence
// stays one line.
func cleanReason(raw string) (string, string) {
	reason := collapseSpace(raw)
	n := utf8.RuneCountInString(reason)
	switch {
	case n == 0:
		return "", msgReasonNeeded
	case n > maxReasonRunes:
		return "", msgReasonTooLong
	}
	return reason, ""
}

// collapseSpace drops control characters (newlines become spaces first) and
// collapses whitespace runs.
func collapseSpace(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r) || r == utf8.RuneError:
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func hashPrefix(h string, n int) string {
	if len(h) <= n {
		return h
	}
	return h[:n]
}
