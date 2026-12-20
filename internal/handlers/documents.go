package handlers

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// Dashboard lists the signed-in user's documents. (Moved here from auth.go.)
func (h *Handlers) Dashboard(w http.ResponseWriter, r *http.Request) {
	user := mustUser(r)
	docs, err := h.Queries.ListDocumentsByOwner(r.Context(), user.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	render(w, r, http.StatusOK, web.Dashboard(h.nav(r), viewDocuments(docs)))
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

	doc, err := h.Queries.CreateDocument(r.Context(), db.CreateDocumentParams{
		OwnerID:     user.ID,
		Filename:    filename,
		ContentType: contentType,
		Size:        size,
		FileHash:    hash,
		StorageKey:  key,
	})
	if err != nil {
		_ = h.Store.Delete(r.Context(), key) // MUST NOT orphan the blob if the insert fails
		h.serverError(w, r, fmt.Errorf("create document: %w", err))
		return
	}

	h.Log.Info("document uploaded",
		"id", uuidString(doc.ID), "owner", user.Email, "size", size, "sha256", hash)
	h.respondWithDocList(w, r)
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
	docs, err := h.Queries.ListDocumentsByOwner(r.Context(), user.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	render(w, r, http.StatusOK, web.DocumentList(viewDocuments(docs)))
}

// ownedDocument is the ONE helper every {id} route starts with, so the owner
// check can't be forgotten. Malformed ids, other people's documents and
// nonexistent ids are all indistinguishable: 404, never 403.
func (h *Handlers) ownedDocument(w http.ResponseWriter, r *http.Request) (db.Document, bool) {
	user := mustUser(r)
	id, ok := parseUUID(chiURLParam(r, "id"))
	if !ok {
		http.NotFound(w, r) // malformed id: rejected before touching the DB
		return db.Document{}, false
	}
	doc, err := h.Queries.GetDocumentForOwner(r.Context(), db.GetDocumentForOwnerParams{ID: id, OwnerID: user.ID})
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
	doc, ok := h.ownedDocument(w, r)
	if !ok {
		return
	}
	h.renderDocumentDetail(w, r, doc, "")
}

// renderDocumentDetail is the single path for the detail page, used by both the
// normal view and a failed invite, so the roster is always loaded the same way.
func (h *Handlers) renderDocumentDetail(w http.ResponseWriter, r *http.Request, doc db.Document, errMsg string) {
	signers, err := h.Queries.ListSignersByDocument(r.Context(), doc.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	status := http.StatusOK
	if errMsg != "" {
		status = http.StatusUnprocessableEntity
	}
	render(w, r, status, web.DocumentDetail(h.nav(r), viewDocument(doc), viewSigners(signers), errMsg))
}

func (h *Handlers) DownloadDocument(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.ownedDocument(w, r)
	if !ok {
		return
	}
	f, err := h.Store.Open(r.Context(), doc.StorageKey)
	if errors.Is(err, fs.ErrNotExist) {
		h.Log.Error("document blob missing", "id", uuidString(doc.ID))
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", doc.ContentType)
	w.Header().Set("Content-Disposition", contentDisposition(doc.Filename))
	w.Header().Set("Content-Length", strconv.FormatInt(doc.Size, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff") // content type is client-supplied
	_, _ = io.Copy(w, f)                                // streamed, never buffered
}

// DeleteDocument removes a DRAFT the caller owns. The Go status check is a
// friendly pre-check; the SQL (AND status = 'draft') is the real enforcement.
func (h *Handlers) DeleteDocument(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.ownedDocument(w, r) // foreign/missing -> 404
	if !ok {
		return
	}
	if doc.Status != "draft" {
		http.Error(w, "Only draft documents can be deleted.", http.StatusUnprocessableEntity)
		return
	}

	user := mustUser(r)
	n, err := h.Queries.DeleteDraftDocument(r.Context(), db.DeleteDraftDocumentParams{ID: doc.ID, OwnerID: user.ID})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 { // lost a race (e.g. it was just sent): the SQL guard refused
		http.Error(w, "Only draft documents can be deleted.", http.StatusUnprocessableEntity)
		return
	}

	if err := h.Store.Delete(r.Context(), doc.StorageKey); err != nil {
		// The row is gone; a stray blob is a cleanup problem, not a user error.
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
