package handlers

import (
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

const timeLayout = "2006-01-02 15:04 UTC"

// viewDocument maps a db row to the plain-string view the templates take.
// It knows nothing about the viewer; viewDocumentFor adds the team context.
func viewDocument(d db.Document) web.DocumentView {
	return web.DocumentView{
		ID:          uuidString(d.ID),
		Filename:    d.Filename,
		ContentType: d.ContentType,
		SizeHuman:   humanizeBytes(d.Size),
		FileHash:    d.FileHash,
		Status:      d.Status,
		CreatedAt:   d.CreatedAt.Time.UTC().Format(timeLayout),
		IsDraft:     d.Status == "draft",
	}
}

// viewDocumentFor adds what depends on WHO is looking: whether they uploaded it,
// which team it is shared with, and whether they may delete it.
// viewerRole is the viewer's role in the document's team ("" if none).
func viewDocumentFor(d db.Document, viewerID pgtype.UUID, teamName, ownerEmail, viewerRole string) web.DocumentView {
	v := viewDocument(d)
	v.TeamName = teamName
	v.OwnerEmail = ownerEmail
	v.IsMine = d.OwnerID == viewerID
	v.CanDelete = v.IsDraft && (v.IsMine || viewerRole == "owner")
	return v
}

func viewDocumentRows(rows []db.ListDocumentsForUserRow, viewerID pgtype.UUID) []web.DocumentView {
	out := make([]web.DocumentView, 0, len(rows))
	for _, r := range rows {
		team := ""
		if r.TeamName != nil {
			team = *r.TeamName
		}
		out = append(out, viewDocumentFor(r.Document, viewerID, team, r.OwnerEmail, r.ViewerRole))
	}
	return out
}

// humanizeBytes renders 1_468_006 as "1.4 MB".
func humanizeBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTP"[exp])
}
