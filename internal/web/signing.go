package web

// SignerView is the template-facing shape of one invited signer.
type SignerView struct {
	Email, Status                       string
	IsSigned                            bool
	SignedName, SignedAt, SignedDocHash string // empty until the signing lesson
	ExpiresAt, InvitedAt                string
}

// SignerRoster is the list shown on the document page.
type SignerRoster struct {
	Signers     []SignerView
	Total       int
	SignedCount int
}
