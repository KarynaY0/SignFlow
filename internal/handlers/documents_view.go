package handlers

import (
	"fmt"

	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

const timeLayout = "2006-01-02 15:04 UTC"

// viewDocument maps a db row to the plain-string view the templates take.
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

func viewDocuments(ds []db.Document) []web.DocumentView {
	out := make([]web.DocumentView, 0, len(ds))
	for _, d := range ds {
		out = append(out, viewDocument(d))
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
