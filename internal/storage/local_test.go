package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSaveOpenDelete(t *testing.T) {
	dir := t.TempDir() + "/nested/uploads" // NewLocalStore must create it
	s, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	payload := strings.Repeat("signflow", 10000)

	key, size, hash, err := s.Save(ctx, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(payload))
	if !keyPattern.MatchString(key) || size != int64(len(payload)) || hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("bad Save result: key=%q size=%d hash=%q", key, size, hash)
	}

	f, err := s.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	f.Close()
	if string(got) != payload {
		t.Fatal("round-trip content mismatch")
	}

	if err := s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatalf("deleting a missing key must not error: %v", err)
	}
}

func TestSaveFailureLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewLocalStore(dir)
	r := io.MultiReader(strings.NewReader("partial"), errReader{})
	if _, _, _, err := s.Save(context.Background(), r); err == nil {
		t.Fatal("expected error")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("half-written file left behind: %v", entries)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestKeyValidationBlocksTraversal(t *testing.T) {
	s, _ := NewLocalStore(t.TempDir())
	ctx := context.Background()
	for _, bad := range []string{"../../etc/passwd", "", "ABCDEF0123456789ABCDEF0123456789", "abc", strings.Repeat("a", 33), "../" + strings.Repeat("a", 29)} {
		if _, err := s.Open(ctx, bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Open(%q) err = %v, want ErrInvalidKey", bad, err)
		}
		if err := s.Delete(ctx, bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Delete(%q) err = %v, want ErrInvalidKey", bad, err)
		}
	}
}
