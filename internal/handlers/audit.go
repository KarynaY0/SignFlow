package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
)

// Audit event types: one per state change (plus the two security signals).
// The strings are stored in audit_events.event_type, so treat them as a
// public format and never rename one that has shipped.
const (
	evtUploaded  = "document.uploaded"
	evtDeleted   = "document.deleted"
	evtSent      = "document.sent"
	evtViewed    = "document.viewed"
	evtSigned    = "document.signed"
	evtCompleted = "document.completed"
	evtDeclined  = "document.declined"

	// Security-relevant: highlighted in the UI.
	evtBadToken = "bad_token"
	evtTamper   = "tamper_detected"
)

// The audit trail is append-only, enforced by a Postgres trigger (migration
// 00006). Honest limit: a database superuser can still DROP that trigger, so
// this is tamper-EVIDENT inside the app, not tamper-PROOF. True immutability
// needs the log shipped off the box.

// auditActor says who did something. Label is frozen at write time (an email
// or "system") so the trail reads correctly after the user/signer is deleted.
type auditActor struct {
	Type             string
	UserID, SignerID pgtype.UUID
	Label            string
}

func actorUser(u db.User) auditActor {
	return auditActor{Type: "user", UserID: u.ID, Label: u.Email}
}

func actorSigner(s db.Signer) auditActor {
	return auditActor{Type: "signer", SignerID: s.ID, Label: s.Email}
}

func actorSystem() auditActor { return auditActor{Type: "system", Label: "system"} }

// actorAnonymous is for a rejected token: nobody nameable.
func actorAnonymous() auditActor { return auditActor{Type: "anonymous", Label: "anonymous"} }

// audit writes one event through q. For state changes, pass a q bound to the
// SAME transaction as the change (h.Queries.WithTx(tx)) so the row and the
// event commit or roll back together.
//
// message must be a complete human sentence composed NOW: the UI renders it
// verbatim and never rebuilds it from joined rows.
func (h *Handlers) audit(ctx context.Context, q *db.Queries, docID pgtype.UUID, eventType, message string, a auditActor) error {
	return q.CreateAuditEvent(ctx, db.CreateAuditEventParams{
		DocumentID: docID, EventType: eventType, Message: message,
		ActorType: a.Type, ActorUserID: a.UserID, ActorSignerID: a.SignerID, ActorLabel: a.Label,
	})
}

// auditBestEffort is for read-path events (a page view) that must never fail
// the request. It logs instead of returning the error. NEVER use it for a
// state change.
func (h *Handlers) auditBestEffort(ctx context.Context, docID pgtype.UUID, eventType, message string, a auditActor) {
	if err := h.audit(ctx, h.Queries, docID, eventType, message, a); err != nil {
		h.Log.Error("audit (best effort)", "event", eventType, "document", uuidString(docID), "err", err)
	}
}

// shortHash is the first 8 hex chars, for human-readable messages.
func shortHash(h string) string {
	if len(h) <= 8 {
		return h
	}
	return h[:8] + "…"
}

// Frozen message builders. Kept together so the wording is consistent.
func msgUploaded(filename string, size int64, hash string) string {
	return fmt.Sprintf("Uploaded %q (%s, SHA-256 %s)", filename, humanizeBytes(size), shortHash(hash))
}
func msgDeleted(filename string) string { return fmt.Sprintf("Deleted draft %q", filename) }
func msgSent(n int) string              { return fmt.Sprintf("Sent for signature to %d signer(s)", n) }
func msgViewed(email string) string     { return email + " opened the signing link" }
func msgSigned(email, name, hash string) string {
	return fmt.Sprintf("%s signed as %q (SHA-256 %s)", email, name, shortHash(hash))
}

const msgCompleted = "All invited signers have signed — document completed"
const msgTamper = "Integrity check FAILED on view — stored file no longer matches the upload hash"

func msgDeclined(email, reason string) string {
	return fmt.Sprintf("%s declined to sign. Reason: %q", email, reason)
}

// AuditJSON (GET /documents/{id}/audit.json) is the owner-scoped trail as JSON.
func (h *Handlers) AuditJSON(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.accessibleDocument(w, r) // foreign/missing -> 404
	if !ok {
		return
	}
	events, err := h.Queries.ListAuditEventsByDocument(r.Context(), doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	type row struct {
		Seq       int64     `json:"seq"`
		Type      string    `json:"event_type"`
		Message   string    `json:"message"`
		ActorType string    `json:"actor_type"`
		Actor     string    `json:"actor"`
		At        time.Time `json:"created_at"`
	}
	out := make([]row, 0, len(events))
	for _, e := range events {
		var seq int64
		if e.Seq != nil {
			seq = *e.Seq
		}
		out = append(out, row{seq, e.EventType, e.Message, e.ActorType, e.ActorLabel, e.CreatedAt.Time.UTC()})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"document_id": uuidString(doc.ID), "events": out})
}

// Team sharing events (written on the DOCUMENT's trail, like every other event).
const (
	evtShared   = "document.shared"
	evtUnshared = "document.unshared"
)

func msgShared(team string) string   { return fmt.Sprintf("Shared with team %q", team) }
func msgUnshared(team string) string { return fmt.Sprintf("Unshared from team %q", team) }
func msgUnsharedLeft(team, email string) string {
	return fmt.Sprintf("Unshared from team %q because %s left the team", team, email)
}
func msgUnsharedRemoved(team, email string) string {
	return fmt.Sprintf("Unshared from team %q because %s was removed from the team", team, email)
}
func msgTeamDeleted(team string) string {
	return fmt.Sprintf("Team %q was deleted — the document is private to its uploader again", team)
}
