package handlers_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
)

// ---- helpers ---------------------------------------------------------------

func (m *captureMailer) teamLinkFor(t *testing.T, to string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	re := regexp.MustCompile(`http://\S+/teams/join/[A-Za-z0-9_-]+`)
	for i := len(m.msgs) - 1; i >= 0; i-- {
		if m.msgs[i].To == to {
			if l := re.FindString(m.msgs[i].Text); l != "" {
				return l
			}
		}
	}
	t.Fatalf("no team invitation emailed to %s", to)
	return ""
}

func localPath(link string) string { return strings.TrimPrefix(link, "http://localhost") }

func (e *env) createTeam(c *http.Client, name string) string {
	e.t.Helper()
	code, body := e.post(c, "/teams", "/teams", url.Values{"name": {name}})
	if code != 200 {
		e.t.Fatalf("create team %q: %d %s", name, code, body)
	}
	var id pgtype.UUID
	if err := e.pool.QueryRow(context.Background(), `SELECT id FROM teams WHERE name=$1`, name).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return uid(id)
}

// joinTeam: owner invites `who`, `whoClient` accepts via the emailed link.
func (e *env) joinTeam(owner *http.Client, teamID string, whoClient *http.Client, who string) {
	e.t.Helper()
	code, body := e.post(owner, "/teams/"+teamID, "/teams/"+teamID+"/invite", url.Values{"email": {who}})
	if code != 200 {
		e.t.Fatalf("invite %s: %d %s", who, code, body)
	}
	p := localPath(e.mailer.teamLinkFor(e.t, who))
	code, body = e.post(whoClient, p, p, url.Values{})
	if code != 200 {
		e.t.Fatalf("accept %s: %d %s", who, code, body)
	}
}

func (e *env) share(c *http.Client, doc db.Document, teamID string) (int, string) {
	// The CSRF token comes from /dashboard (every logged-in user can load it);
	// a document page would be a token-less 404 for someone without access.
	return e.post(c, "/dashboard", "/documents/"+uid(doc.ID)+"/share", url.Values{"team_id": {teamID}})
}

func (e *env) status(c *http.Client, path string) int {
	code, _, _ := e.get(c, path)
	return code
}

func (e *env) hasEvent(doc db.Document, typ, contains string) bool {
	for _, ev := range e.events(doc) {
		if ev.EventType == typ && strings.Contains(ev.Message, contains) {
			return true
		}
	}
	return false
}

func (e *env) memberRole(teamID, email string) string {
	var role string
	err := e.pool.QueryRow(context.Background(),
		`SELECT m.role FROM team_members m JOIN users u ON u.id=m.user_id
		 WHERE m.team_id=$1::uuid AND u.email=$2`, teamID, email).Scan(&role)
	if err != nil {
		return ""
	}
	return role
}

func (e *env) docTeam(doc db.Document) string {
	var name *string
	_ = e.pool.QueryRow(context.Background(),
		`SELECT t.name FROM documents d LEFT JOIN teams t ON t.id=d.team_id WHERE d.id=$1`, doc.ID).Scan(&name)
	if name == nil {
		return ""
	}
	return *name
}

func (e *env) docExists(doc db.Document) bool {
	var n int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM documents WHERE id=$1`, doc.ID).Scan(&n)
	return n == 1
}

type people struct{ alice, bob, carol *http.Client }

func (e *env) trio() people {
	p := people{e.client(), e.client(), e.client()}
	e.register(p.alice, "alice@example.com")
	e.register(p.bob, "bob@example.com")
	e.register(p.carol, "carol@example.com")
	return p
}

// ---- tests -------------------------------------------------------------------

func TestTeamCreateAndValidation(t *testing.T) {
	e := setup(t)
	alice := e.client()
	e.register(alice, "alice@example.com")

	if code, _, _ := e.get(e.client(), "/teams"); code != 200 { // anonymous follows redirect to /login
		t.Fatalf("anonymous /teams should end on the login page, got %d", code)
	}
	anon := e.client()
	anon.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if resp, _ := anon.Get(e.srv.URL + "/teams"); resp.StatusCode != 303 {
		t.Errorf("anonymous /teams = %d, want redirect to login", resp.StatusCode)
	}

	for _, bad := range []string{"", "   ", strings.Repeat("x", 101)} {
		if code, _ := e.post(alice, "/teams", "/teams", url.Values{"name": {bad}}); code != 422 {
			t.Errorf("name %q: status %d, want 422", bad, code)
		}
	}

	id := e.createTeam(alice, "Legal")
	if e.memberRole(id, "alice@example.com") != "owner" {
		t.Error("creator must become the owner in the same transaction")
	}
	_, body, _ := e.get(alice, "/teams/"+id)
	mustContain(t, body, "Legal", "Invite a member", "Delete team")
	_, body, _ = e.get(alice, "/teams")
	mustContain(t, body, "Legal", "owner")

	// The database itself forbids a second owner.
	var bobID pgtype.UUID
	e.register(e.client(), "bob@example.com")
	_ = e.pool.QueryRow(context.Background(), `SELECT id FROM users WHERE email='bob@example.com'`).Scan(&bobID)
	_, err := e.pool.Exec(context.Background(),
		`INSERT INTO team_members (team_id, user_id, role) VALUES ($1::uuid, $2, 'owner')`, id, bobID)
	if err == nil || !strings.Contains(err.Error(), "idx_team_members_one_owner") {
		t.Errorf("second owner must violate the unique index, got %v", err)
	}
}

func TestTeamInvitationFlow(t *testing.T) {
	e := setup(t)
	p := e.trio()
	team := e.createTeam(p.alice, "Legal")

	// A non-member can't touch the team at all (404, not 403).
	for _, path := range []string{"/teams/" + team} {
		if c := e.status(p.bob, path); c != 404 {
			t.Errorf("non-member GET %s = %d, want 404", path, c)
		}
	}
	if code, _ := e.post(p.bob, "/teams", "/teams/"+team+"/invite", url.Values{"email": {"x@example.com"}}); code != 404 {
		t.Errorf("non-member invite = %d, want 404", code)
	}

	// Invalid address, then a good one.
	if code, _ := e.post(p.alice, "/teams/"+team, "/teams/"+team+"/invite", url.Values{"email": {"not-an-email"}}); code != 422 {
		t.Errorf("bad email = %d, want 422", code)
	}
	if code, body := e.post(p.alice, "/teams/"+team, "/teams/"+team+"/invite", url.Values{"email": {"Bob@Example.com"}}); code != 200 {
		t.Fatalf("invite = %d", code)
	} else {
		mustContain(t, body, "Invitation sent to bob@example.com", "Pending invitations")
	}
	link := localPath(e.mailer.teamLinkFor(t, "bob@example.com"))

	t.Run("logged-out visitor sees instructions and changes nothing", func(t *testing.T) {
		code, body, _ := e.get(e.client(), link)
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "Legal", "bob@example.com", "Log in")
		if strings.Contains(body, "Join team") {
			t.Error("no join button for an anonymous visitor")
		}
	})

	t.Run("wrong account: forwarded link is useless (GET and POST are 403)", func(t *testing.T) {
		code, body, _ := e.get(p.carol, link)
		if code != 403 {
			t.Fatalf("GET status %d", code)
		}
		mustContain(t, body, "carol@example.com", "not the invited address")
		if code, _ := e.post(p.carol, link, link, url.Values{}); code != 403 {
			t.Errorf("POST by wrong account = %d, want 403", code)
		}
		if e.memberRole(team, "carol@example.com") != "" {
			t.Error("carol must not have become a member")
		}
	})

	t.Run("garbage token is 404", func(t *testing.T) {
		if c := e.status(p.bob, "/teams/join/"+strings.Repeat("a", 43)); c != 404 {
			t.Errorf("status %d", c)
		}
	})

	t.Run("right account accepts; invite is single-use", func(t *testing.T) {
		code, body, _ := e.get(p.bob, link)
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "Join team")
		if code, body := e.post(p.bob, link, link, url.Values{}); code != 200 {
			t.Fatalf("accept = %d %s", code, body)
		}
		if e.memberRole(team, "bob@example.com") != "member" {
			t.Fatal("bob must be a plain member")
		}
		if code, _ := e.post(p.bob, "/dashboard", link, url.Values{}); code != 410 {
			t.Errorf("replay = %d, want 410", code)
		}
		if c := e.status(p.bob, link); c != 410 {
			t.Errorf("accepted link GET = %d, want 410", c)
		}
		_, body, _ = e.get(p.alice, "/teams/"+team)
		mustContain(t, body, "bob@example.com", "(you)")
		if strings.Contains(body, "Pending invitations") {
			t.Error("accepted invite must leave the pending list")
		}
	})

	t.Run("already-a-member and duplicate-invite rules", func(t *testing.T) {
		if code, body := e.post(p.alice, "/teams/"+team, "/teams/"+team+"/invite", url.Values{"email": {"bob@example.com"}}); code != 422 {
			t.Errorf("inviting an existing member = %d, want 422 (%s)", code, body)
		}
	})

	t.Run("a plain member cannot manage the team (403)", func(t *testing.T) {
		if code, _ := e.post(p.bob, "/teams/"+team, "/teams/"+team+"/invite", url.Values{"email": {"z@example.com"}}); code != 403 {
			t.Errorf("member invite = %d, want 403", code)
		}
		if code, _ := e.post(p.bob, "/teams/"+team, "/teams/"+team+"/delete", url.Values{}); code != 403 {
			t.Errorf("member delete team = %d, want 403", code)
		}
		var alice pgtype.UUID
		_ = e.pool.QueryRow(context.Background(), `SELECT id FROM users WHERE email='alice@example.com'`).Scan(&alice)
		if code, _ := e.post(p.bob, "/teams/"+team, "/teams/"+team+"/members/"+uid(alice)+"/remove", url.Values{}); code != 403 {
			t.Errorf("member remove = %d, want 403", code)
		}
		_, body, _ := e.get(p.bob, "/teams/"+team)
		if strings.Contains(body, "Invite a member") {
			t.Error("a member must not see the invite form")
		}
		mustContain(t, body, "Leave team")
	})

	t.Run("revoked and expired invitations stop working", func(t *testing.T) {
		e.post(p.alice, "/teams/"+team, "/teams/"+team+"/invite", url.Values{"email": {"carol@example.com"}})
		cl := localPath(e.mailer.teamLinkFor(t, "carol@example.com"))
		var inviteID pgtype.UUID
		_ = e.pool.QueryRow(context.Background(), `SELECT id FROM team_invites WHERE email='carol@example.com' AND accepted_at IS NULL`).Scan(&inviteID)

		// expired
		_, _ = e.pool.Exec(context.Background(), `UPDATE team_invites SET expires_at = now() - interval '1 hour' WHERE id=$1`, inviteID)
		if c := e.status(p.carol, cl); c != 410 {
			t.Errorf("expired GET = %d, want 410", c)
		}
		if code, _ := e.post(p.carol, "/dashboard", cl, url.Values{}); code != 410 {
			t.Errorf("expired POST = %d, want 410", code)
		}
		// re-inviting replaces the old pending invite (new token)
		e.post(p.alice, "/teams/"+team, "/teams/"+team+"/invite", url.Values{"email": {"carol@example.com"}})
		var pending int
		_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM team_invites WHERE email='carol@example.com' AND accepted_at IS NULL`).Scan(&pending)
		if pending != 1 {
			t.Fatalf("exactly one pending invite per (team,email), got %d", pending)
		}
		if c := e.status(p.carol, cl); c != 404 {
			t.Errorf("replaced (old) token = %d, want 404", c)
		}
		// revoke the fresh one
		fresh := localPath(e.mailer.teamLinkFor(t, "carol@example.com"))
		_ = e.pool.QueryRow(context.Background(), `SELECT id FROM team_invites WHERE email='carol@example.com' AND accepted_at IS NULL`).Scan(&inviteID)
		if code, _ := e.post(p.alice, "/teams/"+team, "/teams/"+team+"/invites/"+uid(inviteID)+"/revoke", url.Values{}); code != 200 {
			t.Fatalf("revoke = %d", code)
		}
		if c := e.status(p.carol, fresh); c != 404 {
			t.Errorf("revoked link = %d, want 404", c)
		}
		if e.memberRole(team, "carol@example.com") != "" {
			t.Error("carol must not be a member")
		}
	})
}

func TestTeamSharingAccessMatrix(t *testing.T) {
	e := setup(t)
	p := e.trio()
	legal := e.createTeam(p.alice, "Legal")
	e.joinTeam(p.alice, legal, p.bob, "bob@example.com")

	nda := e.upload(p.alice, "nda.txt", []byte("non disclosure"))
	nid := uid(nda.ID)

	t.Run("private by default: teammates and outsiders get 404 everywhere", func(t *testing.T) {
		for _, who := range []*http.Client{p.bob, p.carol} {
			for _, suffix := range []string{"", "/download", "/audit.json"} {
				if c := e.status(who, "/documents/"+nid+suffix); c != 404 {
					t.Errorf("unshared %q = %d, want 404", suffix, c)
				}
			}
		}
		_, body, _ := e.get(p.bob, "/dashboard")
		if strings.Contains(body, "nda.txt") {
			t.Error("unshared document must not be on bob's dashboard")
		}
	})

	t.Run("only the uploader can share, and only with a team they belong to", func(t *testing.T) {
		if code, _ := e.share(p.bob, nda, legal); code != 404 { // bob has no access yet
			t.Errorf("bob sharing alice's private doc = %d, want 404", code)
		}
		other := e.createTeam(p.carol, "Carols")
		if code, body := e.share(p.alice, nda, other); code != 422 {
			t.Errorf("sharing with a foreign team = %d, want 422 (%s)", code, body)
		}
		if e.docTeam(nda) != "" {
			t.Error("document must stay private after a refused share")
		}
		if code, _ := e.share(p.alice, nda, "not-a-uuid"); code != 422 {
			t.Errorf("malformed team id = %d, want 422", code)
		}
	})

	t.Run("sharing grants teammates access and is audited", func(t *testing.T) {
		if code, body := e.share(p.alice, nda, legal); code != 200 {
			t.Fatalf("share = %d %s", code, body)
		}
		if e.docTeam(nda) != "Legal" {
			t.Fatal("document must be shared with Legal")
		}
		if !e.hasEvent(nda, "document.shared", `Shared with team "Legal"`) {
			t.Errorf("share not audited: %v", types(e.events(nda)))
		}
		code, body, _ := e.get(p.bob, "/documents/"+nid)
		if code != 200 {
			t.Fatalf("bob view = %d", code)
		}
		mustContain(t, body, "nda.txt", "alice@example.com", "Legal", "Only the uploader can change sharing", "Audit trail")
		if c, body, _ := e.get(p.bob, "/documents/"+nid+"/download"); c != 200 || body != "non disclosure" {
			t.Errorf("bob download = %d %q", c, body)
		}
		if c := e.status(p.bob, "/documents/"+nid+"/audit.json"); c != 200 {
			t.Errorf("bob audit.json = %d", c)
		}
		_, dash, _ := e.get(p.bob, "/dashboard")
		mustContain(t, dash, "nda.txt", "badge-team", "by alice@example.com")
		_, tp, _ := e.get(p.bob, "/teams/"+legal)
		mustContain(t, tp, "nda.txt", "Shared documents (1)")
		// still invisible to the outsider
		for _, suffix := range []string{"", "/download", "/audit.json"} {
			if c := e.status(p.carol, "/documents/"+nid+suffix); c != 404 {
				t.Errorf("outsider %q = %d, want 404", suffix, c)
			}
		}
		if _, tp, _ := e.get(p.carol, "/teams/"+legal); strings.Contains(tp, "nda.txt") {
			t.Error("outsider must not see team documents")
		}
	})

	t.Run("a teammate can't change sharing (403) but can send the draft for signature", func(t *testing.T) {
		if code, _ := e.share(p.bob, nda, ""); code != 403 {
			t.Errorf("teammate un-share = %d, want 403", code)
		}
		if e.docTeam(nda) != "Legal" {
			t.Error("a refused un-share must change nothing")
		}
		code, body := e.post(p.bob, "/documents/"+nid, "/documents/"+nid+"/invite", url.Values{"emails": {"signer@example.com"}})
		if code != 200 {
			t.Fatalf("teammate invite signers = %d %s", code, body)
		}
		d, _ := e.q.GetDocument(context.Background(), nda.ID)
		if d.Status != "sent" {
			t.Fatalf("status = %s, want sent", d.Status)
		}
		var actor string
		_ = e.pool.QueryRow(context.Background(),
			`SELECT actor_label FROM audit_events WHERE document_id=$1 AND event_type='document.sent'`, nda.ID).Scan(&actor)
		if actor != "bob@example.com" {
			t.Errorf("the audit trail must name WHO sent it, got %q", actor)
		}
		// an outsider still can't
		if code, _ := e.post(p.carol, "/dashboard", "/documents/"+nid+"/invite", url.Values{"emails": {"x@example.com"}}); code != 404 {
			t.Errorf("outsider invite = %d, want 404", code)
		}
	})

	t.Run("moving a document between teams writes two events", func(t *testing.T) {
		doc := e.upload(p.alice, "move.txt", []byte("m"))
		sales := e.createTeam(p.alice, "Sales")
		e.share(p.alice, doc, legal)
		e.share(p.alice, doc, sales)
		if e.docTeam(doc) != "Sales" {
			t.Fatal("must now be shared with Sales")
		}
		if !e.hasEvent(doc, "document.unshared", `Unshared from team "Legal"`) || !e.hasEvent(doc, "document.shared", `Shared with team "Sales"`) {
			t.Errorf("events: %v", types(e.events(doc)))
		}
		before := len(e.events(doc))
		e.share(p.alice, doc, sales) // same team again: no-op, no event
		if len(e.events(doc)) != before {
			t.Error("re-saving the same sharing must not write an event")
		}
		e.share(p.alice, doc, "") // back to private
		if e.docTeam(doc) != "" || !e.hasEvent(doc, "document.unshared", `Unshared from team "Sales"`) {
			t.Errorf("must be private again: %v", types(e.events(doc)))
		}
		if c := e.status(p.bob, "/documents/"+uid(doc.ID)); c != 404 {
			t.Errorf("teammate after un-share = %d, want 404", c)
		}
	})
}

func TestTeamDeleteDraftPermissions(t *testing.T) {
	e := setup(t)
	p := e.trio()
	legal := e.createTeam(p.alice, "Legal")
	e.joinTeam(p.alice, legal, p.bob, "bob@example.com")

	aliceDraft := e.upload(p.alice, "alice-draft.txt", []byte("a"))
	bobDraft := e.upload(p.bob, "bob-draft.txt", []byte("b"))
	e.share(p.alice, aliceDraft, legal)
	e.share(p.bob, bobDraft, legal)

	if code, _ := e.post(p.bob, "/documents/"+uid(aliceDraft.ID), "/documents/"+uid(aliceDraft.ID)+"/delete", url.Values{}); code != 422 {
		t.Errorf("a plain member deleting someone else's draft = %d, want 422", code)
	}
	if !e.docExists(aliceDraft) || e.count(aliceDraft, "document.deleted") != 0 {
		t.Error("a refused delete must change and audit nothing")
	}
	if code, _ := e.post(p.carol, "/dashboard", "/documents/"+uid(aliceDraft.ID)+"/delete", url.Values{}); code != 404 {
		t.Errorf("outsider delete = %d, want 404", code)
	}
	// the team OWNER may delete a member's draft
	if code, body := e.post(p.alice, "/documents/"+uid(bobDraft.ID), "/documents/"+uid(bobDraft.ID)+"/delete", url.Values{}); code != 200 {
		t.Fatalf("team owner deleting a member's draft = %d %s", code, body)
	}
	if e.docExists(bobDraft) {
		t.Error("bob's draft must be gone")
	}
	if !e.hasEvent(bobDraft, "document.deleted", "bob-draft.txt") {
		t.Error("deletion must be audited (and the audit row survives)")
	}
	// the uploader may delete their own shared draft
	if code, _ := e.post(p.alice, "/documents/"+uid(aliceDraft.ID), "/documents/"+uid(aliceDraft.ID)+"/delete", url.Values{}); code != 200 {
		t.Errorf("uploader delete = %d", code)
	}
}

func TestTeamLeaveRemoveAndDelete(t *testing.T) {
	e := setup(t)
	p := e.trio()
	legal := e.createTeam(p.alice, "Legal")
	e.joinTeam(p.alice, legal, p.bob, "bob@example.com")
	e.joinTeam(p.alice, legal, p.carol, "carol@example.com")

	aliceDoc := e.upload(p.alice, "alice.txt", []byte("a"))
	bobDoc := e.upload(p.bob, "bob.txt", []byte("b"))
	carolDoc := e.upload(p.carol, "carol.txt", []byte("c"))
	for who, d := range map[*http.Client]db.Document{p.alice: aliceDoc, p.bob: bobDoc, p.carol: carolDoc} {
		if code, _ := e.share(who, d, legal); code != 200 {
			t.Fatalf("share %s = %d", d.Filename, code)
		}
	}
	if c := e.status(p.carol, "/documents/"+uid(bobDoc.ID)); c != 200 {
		t.Fatalf("carol should see bob's shared doc, got %d", c)
	}

	t.Run("owner cannot leave", func(t *testing.T) {
		if code, _ := e.post(p.alice, "/teams/"+legal, "/teams/"+legal+"/leave", url.Values{}); code != 422 {
			t.Errorf("owner leave = %d, want 422", code)
		}
		if e.memberRole(legal, "alice@example.com") != "owner" {
			t.Error("owner must remain")
		}
	})

	t.Run("leaving takes back YOUR sharing only, with audit events", func(t *testing.T) {
		if code, _ := e.post(p.bob, "/teams/"+legal, "/teams/"+legal+"/leave", url.Values{}); code != 200 {
			t.Fatalf("leave = %d", code)
		}
		if e.memberRole(legal, "bob@example.com") != "" {
			t.Fatal("bob must be gone")
		}
		if e.docTeam(bobDoc) != "" {
			t.Error("bob's document must be private again")
		}
		if !e.hasEvent(bobDoc, "document.unshared", "bob@example.com left the team") {
			t.Errorf("leave not audited: %v", types(e.events(bobDoc)))
		}
		if e.docTeam(aliceDoc) != "Legal" || e.docTeam(carolDoc) != "Legal" {
			t.Error("other people's sharing must be untouched")
		}
		// access follows immediately
		if c := e.status(p.bob, "/documents/"+uid(aliceDoc.ID)); c != 404 {
			t.Errorf("ex-member sees alice's doc: %d, want 404", c)
		}
		if c := e.status(p.bob, "/teams/"+legal); c != 404 {
			t.Errorf("ex-member sees the team: %d, want 404", c)
		}
		if c := e.status(p.carol, "/documents/"+uid(bobDoc.ID)); c != 404 {
			t.Errorf("carol still sees bob's now-private doc: %d, want 404", c)
		}
		if c := e.status(p.bob, "/documents/"+uid(bobDoc.ID)); c != 200 {
			t.Errorf("bob must still own his document: %d", c)
		}
	})

	t.Run("owner removes a member; cannot remove self", func(t *testing.T) {
		var carolID, aliceID pgtype.UUID
		_ = e.pool.QueryRow(context.Background(), `SELECT id FROM users WHERE email='carol@example.com'`).Scan(&carolID)
		_ = e.pool.QueryRow(context.Background(), `SELECT id FROM users WHERE email='alice@example.com'`).Scan(&aliceID)
		if code, body := e.post(p.alice, "/teams/"+legal, "/teams/"+legal+"/members/"+uid(aliceID)+"/remove", url.Values{}); code != 422 {
			t.Errorf("removing the owner = %d, want 422 (%s)", code, body)
		}
		if code, _ := e.post(p.alice, "/teams/"+legal, "/teams/"+legal+"/members/"+uid(carolID)+"/remove", url.Values{}); code != 200 {
			t.Fatalf("remove = %d", code)
		}
		if e.memberRole(legal, "carol@example.com") != "" || e.docTeam(carolDoc) != "" {
			t.Error("carol must be gone and her document private")
		}
		if !e.hasEvent(carolDoc, "document.unshared", "carol@example.com was removed from the team") {
			t.Errorf("removal not audited: %v", types(e.events(carolDoc)))
		}
		if c := e.status(p.carol, "/documents/"+uid(aliceDoc.ID)); c != 404 {
			t.Errorf("removed member still has access: %d", c)
		}
	})

	t.Run("deleting the team keeps every document and audits each", func(t *testing.T) {
		if code, _ := e.post(p.alice, "/teams/"+legal, "/teams/"+legal+"/delete", url.Values{}); code != 200 {
			t.Fatalf("delete team = %d", code)
		}
		var n int
		_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM teams WHERE id=$1::uuid`, legal).Scan(&n)
		if n != 0 {
			t.Error("team must be gone")
		}
		if !e.docExists(aliceDoc) || e.docTeam(aliceDoc) != "" {
			t.Error("documents survive, private again")
		}
		if !e.hasEvent(aliceDoc, "document.unshared", `Team "Legal" was deleted`) {
			t.Errorf("team deletion not audited on the document: %v", types(e.events(aliceDoc)))
		}
		if c := e.status(p.alice, "/documents/"+uid(aliceDoc.ID)); c != 200 {
			t.Errorf("uploader loses access after team deletion: %d", c)
		}
		if c := e.status(p.alice, "/teams/"+legal); c != 404 {
			t.Errorf("deleted team page = %d, want 404", c)
		}
	})
}

func TestTeamNoCrossTeamLeaks(t *testing.T) {
	e := setup(t)
	p := e.trio()
	a := e.createTeam(p.alice, "TeamA")
	b := e.createTeam(p.bob, "TeamB")
	e.joinTeam(p.alice, a, p.carol, "carol@example.com")

	doc := e.upload(p.alice, "secret.txt", []byte("s"))
	e.share(p.alice, doc, a)

	if c := e.status(p.bob, "/documents/"+uid(doc.ID)); c != 404 {
		t.Errorf("member of ANOTHER team sees it: %d", c)
	}
	if c := e.status(p.bob, "/teams/"+a); c != 404 {
		t.Errorf("foreign team page = %d, want 404", c)
	}
	// carol is in TeamA only: she cannot be tricked into sharing with TeamB, and
	// bob (owner of B) cannot pull alice's document into B.
	carolDoc := e.upload(p.carol, "carol.txt", []byte("c"))
	if code, _ := e.share(p.carol, carolDoc, b); code != 422 {
		t.Errorf("share into a team you're not in = %d, want 422", code)
	}
	if code, _ := e.share(p.bob, doc, b); code != 404 {
		t.Errorf("bob sharing a doc he can't access = %d, want 404", code)
	}
	if e.docTeam(doc) != "TeamA" {
		t.Error("document must stay with TeamA")
	}
	// an invite of one team cannot be revoked through another team's URL
	e.post(p.alice, "/teams/"+a, "/teams/"+a+"/invite", url.Values{"email": {"dave@example.com"}})
	var inviteID pgtype.UUID
	_ = e.pool.QueryRow(context.Background(), `SELECT id FROM team_invites WHERE email='dave@example.com'`).Scan(&inviteID)
	if code, _ := e.post(p.bob, "/teams/"+b, "/teams/"+b+"/invites/"+uid(inviteID)+"/revoke", url.Values{}); code != 404 {
		t.Errorf("cross-team revoke = %d, want 404", code)
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM team_invites WHERE email='dave@example.com'`).Scan(&n)
	if n != 1 {
		t.Error("the invite must survive a cross-team revoke attempt")
	}
}
