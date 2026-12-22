package handlers

import (
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// viewSigner maps a db.Signer to plain strings. currentHash is the document's
// live SHA-256 ("" when unknown); a signed signer whose recorded hash differs
// from it is flagged, because the file changed around their signature.
func viewSigner(s db.Signer, currentHash string) web.SignerView {
	v := web.SignerView{
		Email:      s.Email,
		Status:     s.Status,
		IsSigned:   s.Status == "signed",
		IsDeclined: s.Status == "declined",
		ExpiresAt:  s.ExpiresAt.Time.UTC().Format(timeLayout),
		InvitedAt:  s.CreatedAt.Time.UTC().Format(timeLayout),
	}
	if s.SignedName != nil {
		v.SignedName = *s.SignedName
	}
	if s.SignedAt != nil {
		v.SignedAt = s.SignedAt.UTC().Format(timeLayout)
	}
	if s.SignedDocHash != nil {
		v.SignedDocHash = *s.SignedDocHash
	}
	if s.DeclineReason != nil {
		v.DeclineReason = *s.DeclineReason
	}
	v.DiffersFromFile = v.IsSigned && currentHash != "" && v.SignedDocHash != currentHash
	return v
}

func viewSigners(ss []db.Signer, currentHash string) web.SignerRoster {
	roster := web.SignerRoster{Signers: make([]web.SignerView, 0, len(ss)), Total: len(ss)}
	for _, s := range ss {
		v := viewSigner(s, currentHash)
		if v.IsSigned {
			roster.SignedCount++
		}
		if v.IsDeclined {
			roster.DeclinedCount++
		}
		roster.Signers = append(roster.Signers, v)
	}
	return roster
}

// viewIntegrity maps a live integrity result to what the banner needs.
func viewIntegrity(i integrity) web.IntegrityView {
	return web.IntegrityView{
		Matches:      i.Matches,
		Missing:      i.Missing,
		RecordedHash: i.RecordedHash,
		CurrentHash:  i.CurrentHash,
	}
}

// viewAuditEvents maps rows to AuditViews, flagging the security-relevant ones.
// The message is the frozen sentence, passed through untouched.
func viewAuditEvents(es []db.AuditEvent) []web.AuditView {
	out := make([]web.AuditView, 0, len(es))
	for _, e := range es {
		out = append(out, web.AuditView{
			Time:      e.CreatedAt.Time.UTC().Format(timeLayout),
			Message:   e.Message,
			Actor:     e.ActorLabel,
			ActorType: e.ActorType,
			Security:  e.EventType == evtBadToken || e.EventType == evtTamper,
		})
	}
	return out
}
