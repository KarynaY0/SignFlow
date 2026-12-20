package web

// DocumentView is the template-facing shape of a document: plain strings only,
// never db.* or pgtype values.
type DocumentView struct {
	ID, Filename, ContentType, SizeHuman, FileHash, Status, CreatedAt string
	IsDraft                                                           bool
}
