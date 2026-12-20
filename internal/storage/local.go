package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// keyPattern is the ONLY shape of key LocalStore will touch: 32 lowercase hex
// chars. Enforcing it before filepath.Join makes path traversal impossible by
// construction, even if a database value is corrupted.
var keyPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// ErrInvalidKey is returned for any key that is not 32 lowercase hex chars.
var ErrInvalidKey = errors.New("storage: invalid key")

// LocalStore keeps blobs as flat files in baseDir, named by their key.
type LocalStore struct {
	baseDir string
}

// NewLocalStore creates baseDir if missing, so a first run just works.
func NewLocalStore(baseDir string) (*LocalStore, error) {
	if err := os.MkdirAll(baseDir, 0o750); err != nil {
		return nil, fmt.Errorf("create upload dir: %w", err)
	}
	return &LocalStore{baseDir: baseDir}, nil
}

var _ Store = (*LocalStore)(nil)

func (s *LocalStore) Save(ctx context.Context, r io.Reader) (string, int64, string, error) {
	key, err := newKey()
	if err != nil {
		return "", 0, "", err
	}
	path, err := s.safePath(key)
	if err != nil {
		return "", 0, "", err
	}
	// O_EXCL: never overwrite an existing blob.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, "", err
	}

	// Hash while writing: one pass, constant memory.
	h := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(f, h), &ctxReader{ctx: ctx, r: r})
	closeErr := f.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(path) // a failed upload leaves nothing behind
		return "", 0, "", err
	}
	return key, size, hex.EncodeToString(h.Sum(nil)), nil
}

func (s *LocalStore) Open(_ context.Context, key string) (io.ReadCloser, error) {
	path, err := s.safePath(key)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

func (s *LocalStore) Delete(_ context.Context, key string) error {
	path, err := s.safePath(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// safePath validates key BEFORE it is joined to the base directory.
func (s *LocalStore) safePath(key string) (string, error) {
	if !keyPattern.MatchString(key) {
		return "", ErrInvalidKey
	}
	return filepath.Join(s.baseDir, key), nil
}

// newKey is 16 random bytes as 32 hex chars, decoupled from the document UUID.
func newKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ctxReader aborts a copy when the request context is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
