package handlers

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseEmails(t *testing.T) {
	got := parseEmails("Alice@Example.com, bob@example.com;\ncarol@example.com\r\n alice@example.com\tnot-an-email  ,, dave@nodot")
	want := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseEmails = %v, want %v (order preserved, deduped, invalid dropped)", got, want)
	}
	if got := parseEmails("  \n ; , "); len(got) != 0 {
		t.Fatalf("expected no emails, got %v", got)
	}
}

func TestSanitizeFilename(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd":    "passwd",
		`C:\dir\evil.exe`:     "evil.exe",
		"report\r\nX-Evil: 1": "reportX-Evil: 1",
		"":                    "document",
		"..":                  "document",
		"  Contract ž.pdf  ":  "Contract ž.pdf",
	}
	for in, want := range cases {
		if got := sanitizeFilename(in); got != want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", in, got, want)
		}
	}
	if n := len([]rune(sanitizeFilename(strings.Repeat("a", 500)))); n != 200 {
		t.Errorf("long names should be cut to 200 runes, got %d", n)
	}
}

func TestContentDisposition(t *testing.T) {
	got := contentDisposition("My Contract ž.pdf")
	for _, part := range []string{`attachment;`, `filename="My Contract _.pdf"`, `filename*=UTF-8''My%20Contract%20%C5%BE.pdf`} {
		if !strings.Contains(got, part) {
			t.Errorf("%q missing %q", got, part)
		}
	}
}

func TestHumanizeBytes(t *testing.T) {
	cases := map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 1468006: "1.4 MB", 25 << 20: "25.0 MB"}
	for in, want := range cases {
		if got := humanizeBytes(in); got != want {
			t.Errorf("humanizeBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestParseUUID(t *testing.T) {
	if _, ok := parseUUID("not-a-uuid"); ok {
		t.Fatal("malformed id must be rejected")
	}
	if _, ok := parseUUID("123e4567e89b12d3a456426614174000"); ok {
		t.Fatal("only the canonical hyphenated form is accepted")
	}
	u, ok := parseUUID("123e4567-e89b-12d3-a456-426614174000")
	if !ok || uuidString(u) != "123e4567-e89b-12d3-a456-426614174000" {
		t.Fatalf("round trip failed: %v %v", ok, uuidString(u))
	}
}
