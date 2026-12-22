package web

// DocumentView is the template-facing shape of a document: plain strings only,
// never db.* or pgtype values.
type DocumentView struct {
	ID, Filename, ContentType, SizeHuman, FileHash, Status, CreatedAt string
	IsDraft                                                           bool
	// Team sharing (lesson: teams). TeamName == "" means the document is private.
	TeamName, OwnerEmail string
	IsMine               bool // you uploaded it
	CanDelete            bool // a draft AND (you uploaded it OR you own its team)
}
