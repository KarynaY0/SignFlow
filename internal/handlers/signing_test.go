package handlers

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/storage"
)

func TestShortHash(t *testing.T) {
	if got := shortHash("4a7d1ed4aaaaaaaaaaaa"); got != "4a7d1ed4…" {
		t.Errorf("shortHash = %q", got)
	}
	if got := shortHash("abc"); got != "abc" {
		t.Errorf("short input must pass through, got %q", got)
	}
}

func TestFrozenMessages(t *testing.T) {
	if got := msgUploaded("notes.txt", 12, "4a7d1ed4ffff"); got != `Uploaded "notes.txt" (12 B, SHA-256 4a7d1ed4…)` {
		t.Errorf("msgUploaded = %q", got)
	}
	if got := msgDeleted("notes.txt"); got != `Deleted draft "notes.txt"` {
		t.Errorf("msgDeleted = %q", got)
	}
	if got := msgSent(2); got != "Sent for signature to 2 signer(s)" {
		t.Errorf("msgSent = %q", got)
	}
	if got := msgDeclined("a@b.co", "wrong terms"); !strings.Contains(got, "wrong terms") || !strings.Contains(got, "a@b.co") {
		t.Errorf("decline message must carry signer and reason, got %q", got)
	}
}

func TestActors(t *testing.T) {
	u := db.User{ID: pgtype.UUID{Bytes: [16]byte{1}, Valid: true}, Email: "owner@x.co"}
	s := db.Signer{ID: pgtype.UUID{Bytes: [16]byte{2}, Valid: true}, Email: "signer@x.co"}

	if a := actorUser(u); a.Type != "user" || !a.UserID.Valid || a.SignerID.Valid || a.Label != "owner@x.co" {
		t.Errorf("actorUser = %+v", a)
	}
	if a := actorSigner(s); a.Type != "signer" || !a.SignerID.Valid || a.UserID.Valid || a.Label != "signer@x.co" {
		t.Errorf("actorSigner = %+v", a)
	}
	if a := actorSystem(); a.Type != "system" || a.Label != "system" {
		t.Errorf("actorSystem = %+v", a)
	}
	if a := actorAnonymous(); a.Type != "anonymous" || a.UserID.Valid || a.SignerID.Valid {
		t.Errorf("actorAnonymous = %+v", a)
	}
}

func TestCleanName(t *testing.T) {
	if n, msg := cleanName("  Ada \t  Lovelace\r\n"); n != "Ada Lovelace" || msg != "" {
		t.Errorf("cleanName = %q, %q", n, msg)
	}
	for _, bad := range []string{"", "   ", "A", strings.Repeat("x", 201)} {
		if _, msg := cleanName(bad); msg == "" {
			t.Errorf("cleanName(%q) should be rejected", bad)
		}
	}
	if n, msg := cleanName("Jonas Ūkanis"); n != "Jonas Ūkanis" || msg != "" {
		t.Errorf("unicode names must pass, got %q %q", n, msg)
	}
}

func TestCleanReason(t *testing.T) {
	if r, msg := cleanReason("wrong\nprice\x00 listed"); r != "wrong price listed" || msg != "" {
		t.Errorf("cleanReason must flatten to one line, got %q %q", r, msg)
	}
	if _, msg := cleanReason("   "); msg == "" {
		t.Error("empty reason must be rejected")
	}
	if _, msg := cleanReason(strings.Repeat("r", 501)); msg == "" {
		t.Error("over-long reason must be rejected")
	}
}

func TestSignerExpiredAndCanAct(t *testing.T) {
	future := pgtype.Timestamptz{Time: time.Now().Add(time.Hour), Valid: true}
	past := pgtype.Timestamptz{Time: time.Now().Add(-time.Hour), Valid: true}
	sent, completed := db.Document{Status: "sent"}, db.Document{Status: "completed"}

	if !canAct(db.Signer{Status: "pending", ExpiresAt: future}, sent) {
		t.Error("pending + sent + unexpired must be able to act")
	}
	if canAct(db.Signer{Status: "pending", ExpiresAt: past}, sent) {
		t.Error("expired link must not act")
	}
	if canAct(db.Signer{Status: "signed", ExpiresAt: future}, sent) {
		t.Error("spent token must not act")
	}
	if canAct(db.Signer{Status: "pending", ExpiresAt: future}, completed) {
		t.Error("closed document must not accept actions")
	}
}

// The core "recompute, don't trust" property, DB-free: tamper -> mismatch,
// restore -> match again (the check is live, not a stored flag).
func TestCheckIntegrityIsLive(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Store: store}
	key, _, hash, err := store.Save(context.Background(), strings.NewReader("hello contract"))
	if err != nil {
		t.Fatal(err)
	}
	doc := db.Document{StorageKey: key, FileHash: hash}
	r := httptest.NewRequest("GET", "/", nil)

	got, err := h.checkIntegrity(r, doc)
	if err != nil || !got.Matches || got.CurrentHash != hash {
		t.Fatalf("untouched file must match: %+v err=%v", got, err)
	}

	path := dir + "/" + key
	orig, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(orig, '!'), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _ = h.checkIntegrity(r, doc)
	if got.Matches || got.CurrentHash == hash || got.CurrentHash == "" {
		t.Fatalf("tampered file must NOT match and must report the altered hash: %+v", got)
	}
	if got.RecordedHash != hash {
		t.Errorf("recorded hash must stay the upload hash, got %q", got.RecordedHash)
	}

	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ = h.checkIntegrity(r, doc); !got.Matches {
		t.Fatalf("restoring the file must turn the check green again: %+v", got)
	}

	_ = os.Remove(path)
	if got, err = h.checkIntegrity(r, doc); err != nil || !got.Missing || got.Matches {
		t.Fatalf("missing blob must be reported as Missing, not an error: %+v err=%v", got, err)
	}
}

func TestViewSignersFlagsDiffering(t *testing.T) {
	name, h1 := "Ada", "aaaa"
	signed := db.Signer{Status: "signed", SignedName: &name, SignedDocHash: &h1}
	if v := viewSigner(signed, "aaaa"); v.DiffersFromFile {
		t.Error("same hash must not be flagged")
	}
	if v := viewSigner(signed, "bbbb"); !v.DiffersFromFile {
		t.Error("different hash must be flagged '⚠ differs'")
	}
	if v := viewSigner(db.Signer{Status: "pending"}, "bbbb"); v.DiffersFromFile {
		t.Error("pending signer has nothing to differ")
	}
	reason := "no thanks"
	r := viewSigners([]db.Signer{signed, {Status: "declined", DeclineReason: &reason}}, "aaaa")
	if r.Total != 2 || r.SignedCount != 1 || r.DeclinedCount != 1 || r.Signers[1].DeclineReason != reason {
		t.Errorf("roster = %+v", r)
	}
}

func TestViewAuditEventsFlagsSecurity(t *testing.T) {
	evs := []db.AuditEvent{
		{EventType: evtSigned, Message: "m1", ActorLabel: "a"},
		{EventType: evtBadToken, Message: "m2", ActorLabel: "b"},
		{EventType: evtTamper, Message: "m3", ActorLabel: "c"},
	}
	got := viewAuditEvents(evs)
	if got[0].Security || !got[1].Security || !got[2].Security {
		t.Errorf("security flags wrong: %+v", got)
	}
	if got[0].Message != "m1" {
		t.Error("message must be rendered verbatim")
	}
}
