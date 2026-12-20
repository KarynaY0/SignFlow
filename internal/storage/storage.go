// Package storage keeps uploaded document bytes behind an interface. It is the
// same seam as email.Sender: LocalStore for development, an S3-style store
// later. Railway's container filesystem is ephemeral, so in production
// LocalStore must be pointed at a mounted volume.
package storage

import (
	"context"
	"io"
)

type Store interface {
	// Save streams r to storage and returns a generated key, the number of
	// bytes written and the lowercase hex SHA-256 of those bytes. The hash is
	// computed in the SAME pass as the write; the file is never fully buffered.
	Save(ctx context.Context, r io.Reader) (key string, size int64, sha256hex string, err error)

	// Open returns the stored bytes. The caller closes the reader.
	Open(ctx context.Context, key string) (io.ReadCloser, error)

	// Delete removes the blob. Deleting a missing key is NOT an error.
	Delete(ctx context.Context, key string) error
}
