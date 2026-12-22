package web

// TeamRowView is one line of the "your teams" list.
type TeamRowView struct {
	ID, Name, Role string
	MemberCount    int
	IsOwner        bool
}

type MemberView struct {
	UserID, Email, Role, JoinedAt string
	IsOwner, IsYou, CanRemove     bool
}

type PendingInviteView struct {
	ID, Email, ExpiresAt string
}

// TeamDocView is a document shared with the team.
type TeamDocView struct {
	ID, Filename, SizeHuman, Status, OwnerEmail, CreatedAt string
}

// TeamView is everything the team page needs. Invites is only filled for the owner.
type TeamView struct {
	ID, Name, Role string
	IsOwner        bool
	Members        []MemberView
	Invites        []PendingInviteView
	Docs           []TeamDocView
}

// JoinView drives the invitation page. State is one of:
// "login" (not signed in), "mismatch" (signed in as someone else), "ready".
type JoinView struct {
	Token, TeamName, InvitedEmail, YourEmail, State string
}

// TeamOption is one choice in the "share with a team" dropdown.
type TeamOption struct {
	ID, Name string
}

// ShareView is the sharing card on the document page.
type ShareView struct {
	CanShare   bool // only the uploader may change sharing
	TeamID     string
	TeamName   string // "" = private
	OwnerEmail string // who uploaded it (shown to teammates)
	Options    []TeamOption
}
