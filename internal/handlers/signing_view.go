package handlers

import (
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// viewSigner maps a db.Signer to plain strings. Signed-state fields are wired
// now and simply stay empty until the signing lesson fills them in.
func viewSigner(s db.Signer) web.SignerView {
	v := web.SignerView{
		Email:     s.Email,
		Status:    s.Status,
		IsSigned:  s.Status == "signed",
		ExpiresAt: s.ExpiresAt.Time.UTC().Format(timeLayout),
		InvitedAt: s.CreatedAt.Time.UTC().Format(timeLayout),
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
	return v
}

func viewSigners(ss []db.Signer) web.SignerRoster {
	roster := web.SignerRoster{Signers: make([]web.SignerView, 0, len(ss)), Total: len(ss)}
	for _, s := range ss {
		v := viewSigner(s)
		if v.IsSigned {
			roster.SignedCount++
		}
		roster.Signers = append(roster.Signers, v)
	}
	return roster
}
