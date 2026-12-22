package handlers

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
)

func TestCleanTeamName(t *testing.T) {
	if n, msg := cleanTeamName("  Legal \t Ops \n"); n != "Legal Ops" || msg != "" {
		t.Errorf("cleanTeamName = %q, %q", n, msg)
	}
	if n, msg := cleanTeamName("Sąjunga ✍️"); n == "" || msg != "" {
		t.Errorf("unicode names must pass: %q %q", n, msg)
	}
	for _, bad := range []string{"", "   ", "\n\t", strings.Repeat("x", 101)} {
		if _, msg := cleanTeamName(bad); msg == "" {
			t.Errorf("cleanTeamName(%q) should be rejected", bad)
		}
	}
	if _, msg := cleanTeamName(strings.Repeat("x", 100)); msg != "" {
		t.Error("exactly 100 characters is allowed")
	}
}

func TestTeamInviteMessageEscapesAndCarriesLink(t *testing.T) {
	m := teamInviteMessage("bob@x.co", `Sales <script>`, "alice@x.co", "http://localhost/teams/join/abc")
	if m.To != "bob@x.co" || !strings.Contains(m.Text, "http://localhost/teams/join/abc") {
		t.Errorf("text part must carry the link: %+v", m)
	}
	if strings.Contains(m.HTML, "<script>") {
		t.Errorf("team name must be HTML-escaped in the HTML part: %s", m.HTML)
	}
}

// The delete permission is the subtle rule: a draft may be deleted by its
// uploader OR by the owner of the team it is shared with, never by a plain member.
func TestViewDocumentForCanDelete(t *testing.T) {
	me := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	other := pgtype.UUID{Bytes: [16]byte{2}, Valid: true}
	draft := func(owner pgtype.UUID) db.Document { return db.Document{OwnerID: owner, Status: "draft"} }
	sent := db.Document{OwnerID: me, Status: "sent"}

	cases := []struct {
		name string
		doc  db.Document
		role string
		want bool
	}{
		{"uploader deletes own draft", draft(me), "", true},
		{"uploader deletes own shared draft", draft(me), "member", true},
		{"team owner deletes a member's draft", draft(other), "owner", true},
		{"plain member cannot delete someone else's draft", draft(other), "member", false},
		{"non-draft is never deletable", sent, "owner", false},
	}
	for _, c := range cases {
		if got := viewDocumentFor(c.doc, me, "", "x@y.co", c.role).CanDelete; got != c.want {
			t.Errorf("%s: CanDelete = %v, want %v", c.name, got, c.want)
		}
	}
	if v := viewDocumentFor(draft(other), me, "Legal", "o@y.co", "member"); v.IsMine || v.TeamName != "Legal" || v.OwnerEmail != "o@y.co" {
		t.Errorf("team context not carried: %+v", v)
	}
}

func TestTeamAuditMessages(t *testing.T) {
	for _, m := range []string{
		msgShared("Legal"), msgUnshared("Legal"), msgTeamDeleted("Legal"),
		msgUnsharedLeft("Legal", "b@x.co"), msgUnsharedRemoved("Legal", "b@x.co"),
	} {
		if !strings.Contains(m, `"Legal"`) {
			t.Errorf("message must freeze the team name: %q", m)
		}
	}
	if !strings.Contains(msgUnsharedLeft("L", "b@x.co"), "b@x.co") {
		t.Error("left message must name the person")
	}
}
