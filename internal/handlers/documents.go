package handlers

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// Dashboard lists every document the signed-in user may see: the ones they
// uploaded plus the ones shared with a team they belong to.
func (h *Handlers) Dashboard(w http.ResponseWriter, r *http.Request) {
	user := mustUser(r)
	rows, err := h.Queries.ListDocumentsForUser(r.Context(), user.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	render(w, r, http.StatusOK, web.Dashboard(h.nav(r), viewDocumentRows(rows, user.ID)))
}

// UploadDocument streams the uploaded file to the Store, hashing it in the same
// pass. The file is never buffered whole in memory: we walk the multipart body
// with MultipartReader instead of r.FormFile (which would spool parts through
// ParseMultipartForm).
//
// CSRF: the htmx upload carries the token in the X-CSRF-Token header, which
// gorilla/csrf reads BEFORE the body, so the stream is consumed only once.
func (h *Handlers) UploadDocument(w http.ResponseWriter, r *http.Request) {
	user := mustUser(r)

	// Hard cap on the request. A little slack for multipart framing; the exact
	// file-size limit is re-checked after Save.
	r.Body = http.MaxBytesReader(w, r.Body, h.Cfg.MaxUploadBytes+1024)

	part, err := nextFilePart(r)
	if err != nil {
		if isTooLarge(err) {
			http.Error(w, "File too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Please choose a file to upload.", http.StatusBadRequest)
		return
	}
	defer part.Close()

	filename := sanitizeFilename(part.FileName())
	contentType := cleanContentType(part.Header.Get("Content-Type"))

	key, size, hash, err := h.Store.Save(r.Context(), part) // stream + hash in one pass
	if err != nil {
		if isTooLarge(err) {
			http.Error(w, "File too large", http.StatusRequestEntityTooLarge)
			return
		}
		h.serverError(w, r, fmt.Errorf("save upload: %w", err))
		return
	}
	if size > h.Cfg.MaxUploadBytes {
		_ = h.Store.Delete(r.Context(), key)
		http.Error(w, "File too large", http.StatusRequestEntityTooLarge)
		return
	}
	if size == 0 {
		_ = h.Store.Delete(r.Context(), key)
		http.Error(w, "That file is empty.", http.StatusUnprocessableEntity)
		return
	}

	// The row and its audit event commit together. On ANY failure after Save,
	// the blob is removed so no orphan is left on disk.
	doc, err := h.createDocument(r.Context(), user, db.CreateDocumentParams{
		OwnerID:     user.ID,
		Filename:    filename,
		ContentType: contentType,
		Size:        size,
		FileHash:    hash,
		StorageKey:  key,
	})
	if err != nil {
		_ = h.Store.Delete(context.Background(), key) // MUST NOT orphan the blob
		h.serverError(w, r, fmt.Errorf("create document: %w", err))
		return
	}

	h.Log.Info("document uploaded",
		"id", uuidString(doc.ID), "owner", user.Email, "size", size, "sha256", hash)
	h.respondWithDocList(w, r)
}

// createDocument inserts the document and its 'uploaded' audit event in one
// transaction.
func (h *Handlers) createDocument(ctx context.Context, user db.User, p db.CreateDocumentParams) (db.Document, error) {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return db.Document{}, err
	}
	defer tx.Rollback(context.Background()) // safety net; no-op after Commit
	q := h.Queries.WithTx(tx)

	doc, err := q.CreateDocument(ctx, p)
	if err != nil {
		return db.Document{}, err
	}
	if err := h.audit(ctx, q, doc.ID, evtUploaded, msgUploaded(p.Filename, p.Size, p.FileHash), actorUser(user)); err != nil {
		return db.Document{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return db.Document{}, err
	}
	return doc, nil
}

// nextFilePart advances the multipart stream to the part named "file".
func nextFilePart(r *http.Request) (*multipart.Part, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	for {
		p, err := mr.NextPart()
		if err != nil { // io.EOF here means there was no "file" field
			return nil, err
		}
		if p.FormName() == "file" && p.FileName() != "" {
			return p, nil
		}
		_ = p.Close()
	}
}

func isTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// respondWithDocList answers htmx requests with the refreshed #doc-list
// partial and plain form posts with a redirect.
func (h *Handlers) respondWithDocList(w http.ResponseWriter, r *http.Request) {
	if !isHTMX(r) {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	user := mustUser(r)
	rows, err := h.Queries.ListDocumentsForUser(r.Context(), user.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	render(w, r, http.StatusOK, web.DocumentList(viewDocumentRows(rows, user.ID)))
}

// accessibleDocument is the ONE helper every {id} route starts with, so the
// access rule lives in exactly one place: you may open a document if you
// uploaded it OR it is shared with a team you belong to. A foreign, unshared or
// missing document all look the same: 404, never 403, so ids can't be probed.
func (h *Handlers) accessibleDocument(w http.ResponseWriter, r *http.Request) (db.Document, bool) {
	user := mustUser(r)
	id, ok := parseUUID(chiURLParam(r, "id"))
	if !ok {
		http.NotFound(w, r) // malformed id: rejected before touching the DB
		return db.Document{}, false
	}
	doc, err := h.Queries.GetDocumentForUser(r.Context(), db.GetDocumentForUserParams{ID: id, UserID: user.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r) // foreign OR missing
		return db.Document{}, false
	}
	if err != nil {
		h.serverError(w, r, err)
		return db.Document{}, false
	}
	return doc, true
}

func (h *Handlers) ViewDocument(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.accessibleDocument(w, r)
	if !ok {
		return
	}
	h.renderDocumentDetail(w, r, doc, "")
}

// renderDocumentDetail is the single path for the detail page, used by both the
// normal view and a failed invite, so everything is always loaded the same way:
// live integrity check, signers, audit trail.
func (h *Handlers) renderDocumentDetail(w http.ResponseWriter, r *http.Request, doc db.Document, errMsg string) {
	ctx := r.Context()

	// Live, every view: not a stored flag.
	integ, err := h.checkIntegrity(r, doc)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if !integ.Matches {
		// Read-path event: best effort, written BEFORE the trail is loaded so
		// this very view shows it. It must never fail the page.
		msg := msgTamper
		if integ.Missing {
			msg = "Integrity check FAILED on view — stored file is missing"
		}
		h.auditBestEffort(ctx, doc.ID, evtTamper, msg, actorUser(mustUser(r)))
	}

	signers, err := h.Queries.ListSignersByDocument(ctx, doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	events, err := h.Queries.ListAuditEventsByDocument(ctx, doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	user := mustUser(r)
	dv, share, err := h.documentContext(ctx, user, doc)
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	status := http.StatusOK
	if errMsg != "" {
		status = http.StatusUnprocessableEntity
	}
	render(w, r, status, web.DocumentDetail(h.nav(r), dv, share, viewIntegrity(integ),
		viewSigners(signers, integ.CurrentHash), viewAuditEvents(events), errMsg))
}

// DownloadDocument is the owner's download. Signers use SignDownload; both go
// through the shared streamDocument.
func (h *Handlers) DownloadDocument(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.accessibleDocument(w, r)
	if !ok {
		return
	}
	h.streamDocument(w, r, doc)
}

// DeleteDocument removes a DRAFT the caller owns. The Go status check is a
// friendly pre-check; the SQL (AND status = 'draft') is the real enforcement.
func (h *Handlers) DeleteDocument(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.accessibleDocument(w, r) // foreign/missing -> 404
	if !ok {
		return
	}
	if doc.Status != "draft" {
		http.Error(w, "Only a draft can be deleted, and only by its uploader or the owner of its team.", http.StatusUnprocessableEntity)
		return
	}

	user := mustUser(r)
	n, err := h.deleteDraft(r.Context(), user, doc)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 { // lost a race (e.g. it was just sent): the SQL guard refused
		http.Error(w, "Only a draft can be deleted, and only by its uploader or the owner of its team.", http.StatusUnprocessableEntity)
		return
	}

	// AFTER commit, best effort: the row is gone; a stray blob is a cleanup
	// problem, not a user error.
	if err := h.Store.Delete(r.Context(), doc.StorageKey); err != nil {
		h.Log.Error("delete blob", "id", uuidString(doc.ID), "err", err)
	}
	h.Log.Info("document deleted", "id", uuidString(doc.ID), "owner", user.Email)

	// From the detail page (htmx target is not #doc-list) go back to the dashboard.
	if isHTMX(r) && r.Header.Get("HX-Target") != "doc-list" {
		w.Header().Set("HX-Redirect", "/dashboard")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.respondWithDocList(w, r)
}

// deleteDraft removes a draft and writes its 'deleted' audit event in one
// transaction. The audit rows of the document stay behind (no foreign key).
func (h *Handlers) deleteDraft(ctx context.Context, user db.User, doc db.Document) (int64, error) {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)

	n, err := q.DeleteDraftDocument(ctx, db.DeleteDraftDocumentParams{ID: doc.ID, UserID: user.ID})
	if err != nil {
		return 0, err
	}
	if n == 1 {
		if err := h.audit(ctx, q, doc.ID, evtDeleted, msgDeleted(doc.Filename), actorUser(user)); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}

// sanitizeFilename keeps only the base name and drops control characters, so a
// hostile client name can't smuggle paths or header injection.
func sanitizeFilename(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if r := []rune(name); len(r) > 200 {
		name = string(r[:200])
	}
	if name == "" || name == "." || name == ".." {
		return "document"
	}
	return name
}

// cleanContentType keeps only the media type of a client-supplied header.
func cleanContentType(v string) string {
	mt, _, err := mime.ParseMediaType(v)
	if err != nil || mt == "" {
		return "application/octet-stream"
	}
	return mt
}

// contentDisposition builds an RFC 6266 header carrying the original filename
// twice: an ASCII fallback (filename=) and the exact UTF-8 name (filename*=).
func contentDisposition(name string) string {
	ascii := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' || r == '%' {
			return '_'
		}
		return r
	}, name)
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, ascii, rfc5987Escape(name))
}

func rfc5987Escape(s string) string {
	// PathEscape leaves a few chars RFC 5987's attr-char set doesn't allow.
	e := url.PathEscape(s)
	return strings.NewReplacer("'", "%27", "(", "%28", ")", "%29", "*", "%2A").Replace(e)
}

// documentContext loads what the detail page needs beyond the row itself: the
// team it is shared with, who uploaded it, the viewer's role in that team, and
// (for the uploader) the teams they could share it with.
func (h *Handlers) documentContext(ctx context.Context, user db.User, doc db.Document) (web.DocumentView, web.ShareView, error) {
	share := web.ShareView{CanShare: doc.OwnerID == user.ID}
	teamName, role := "", ""

	if doc.TeamID.Valid {
		t, err := h.Queries.GetTeamForMember(ctx, db.GetTeamForMemberParams{TeamID: doc.TeamID, UserID: user.ID})
		switch {
		case err == nil:
			teamName, role = t.Name, t.Role
			share.TeamID, share.TeamName = uuidString(t.ID), t.Name
		case errors.Is(err, pgx.ErrNoRows):
			// shared with a team the viewer is no longer in: show as private
		default:
			return web.DocumentView{}, share, err
		}
	}

	ownerEmail := user.Email
	if doc.OwnerID != user.ID {
		owner, err := h.Queries.GetUserByID(ctx, doc.OwnerID)
		if err != nil {
			return web.DocumentView{}, share, err
		}
		ownerEmail = owner.Email
	}
	share.OwnerEmail = ownerEmail

	if share.CanShare {
		teams, err := h.Queries.ListTeamsForUser(ctx, user.ID)
		if err != nil {
			return web.DocumentView{}, share, err
		}
		for _, t := range teams {
			share.Options = append(share.Options, web.TeamOption{ID: uuidString(t.ID), Name: t.Name})
		}
	}
	return viewDocumentFor(doc, user.ID, teamName, ownerEmail, role), share, nil
}
