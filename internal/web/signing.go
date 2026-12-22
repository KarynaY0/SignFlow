package web

// SignerView is the template-facing shape of one invited signer.
type SignerView struct {
	Email, Status                       string
	IsSigned, IsDeclined                bool
	SignedName, SignedAt, SignedDocHash string // empty until the signer signs
	DeclineReason                       string // empty unless declined
	// DiffersFromFile is true when this signature's hash is not the file's
	// current hash: the file changed after (or while) this person signed.
	DiffersFromFile      bool
	ExpiresAt, InvitedAt string
}

// SignerRoster is the list shown on the document page.
type SignerRoster struct {
	Signers       []SignerView
	Total         int
	SignedCount   int
	DeclinedCount int
}

// IntegrityView is the outcome of a LIVE re-hash of the stored file:
// the hash recorded at upload versus the hash of the bytes right now.
type IntegrityView struct {
	Matches      bool
	Missing      bool // the stored file could not be found
	RecordedHash string
	CurrentHash  string
}

// SigningView is everything the public signing pages need about one signer's
// request. No internal ids: the token is the whole authorization.
type SigningView struct {
	Token       string
	SignerEmail string
	Filename    string
	ContentType string
	SizeHuman   string
	ExpiresAt   string

	// Filled once the signer has acted.
	SignedName, SignedAt, SignedHash string
	DeclineReason, DeclinedNote      string

	Integrity IntegrityView
}

// AuditView is one audit_events row, ready to render. Message is the frozen
// sentence written at event time; it is shown verbatim.
type AuditView struct {
	Time, Message, Actor, ActorType string
	Security                        bool // bad_token / tamper_detected
}
