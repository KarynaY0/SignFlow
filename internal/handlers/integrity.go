package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"

	"github.com/KarynaY0/SignFlow/internal/db"
)

// integrity is the result of re-hashing a stored blob right now.
type integrity struct {
	RecordedHash string // documents.file_hash, written at upload
	CurrentHash  string // SHA-256 of the bytes on disk at this instant
	Matches      bool
	Missing      bool // the blob could not be found at all
}

// checkIntegrity re-opens the stored bytes and hashes them NOW. It is live: it
// runs on every relevant page view and before every signature, and the result
// is never cached or stored as a flag, so restoring a file turns the banner
// green again.
//
// RECOMPUTE, DON'T TRUST: documents.file_hash is a claim about the past. The
// value that gets signed is always CurrentHash.
func (h *Handlers) checkIntegrity(r *http.Request, doc db.Document) (integrity, error) {
	res := integrity{RecordedHash: doc.FileHash}
	f, err := h.Store.Open(r.Context(), doc.StorageKey)
	if errors.Is(err, fs.ErrNotExist) {
		res.Missing = true
		return res, nil
	}
	if err != nil {
		return res, err
	}
	defer f.Close()

	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil { // streamed, never buffered
		return res, err
	}
	res.CurrentHash = hex.EncodeToString(sum.Sum(nil))
	res.Matches = res.CurrentHash == doc.FileHash
	return res, nil
}

// streamDocument is the ONE place a stored document is sent to a client. Both
// the owner download and the signer download call it, so headers can't drift.
func (h *Handlers) streamDocument(w http.ResponseWriter, r *http.Request, doc db.Document) {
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

	// The blob may have been altered since upload (that is what the integrity
	// banner is for), so Content-Length comes from the file on disk, not from
	// the size recorded at upload; otherwise a tampered file would be cut off
	// or the response would be malformed.
	size := doc.Size
	if st, err := statSize(f); err == nil {
		size = st
	}

	w.Header().Set("Content-Type", doc.ContentType)
	w.Header().Set("Content-Disposition", contentDisposition(sanitizeFilename(doc.Filename)))
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff") // content type is client-supplied
	_, _ = io.Copy(w, f)                                // streamed, never buffered
}

// statSize returns the size of the open blob when the reader supports Stat
// (os.File does).
func statSize(rc io.ReadCloser) (int64, error) {
	s, ok := rc.(interface{ Stat() (fs.FileInfo, error) })
	if !ok {
		return 0, errors.New("no stat")
	}
	fi, err := s.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}
