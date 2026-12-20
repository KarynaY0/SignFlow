package auth

import (
	"regexp"
	"testing"
)

func TestGenerateTokenHashesMatch(t *testing.T) {
	raw, hash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if hash != HashToken(raw) || raw == hash {
		t.Fatal("hash must be SHA-256 of raw, and distinct from it")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(raw) {
		t.Errorf("raw token should be 43 url-safe base64 chars, got %q", raw)
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(hash) {
		t.Errorf("hash should be 64 lowercase hex chars, got %q", hash)
	}
	raw2, _, _ := GenerateToken()
	if raw == raw2 {
		t.Fatal("tokens must be unique")
	}
	if HashToken("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("HashToken is not plain SHA-256 hex")
	}
}
