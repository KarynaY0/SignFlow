package handlers_test

// End-to-end test against a REAL Postgres. It is skipped unless
// SIGNFLOW_TEST_DATABASE_URL is set, e.g.
//
//	SIGNFLOW_TEST_DATABASE_URL='postgres://postgres@localhost:5432/signflow_test?sslmode=disable' go test ./internal/handlers
//
// WARNING: it DROPS and recreates the public schema of that database.

import (
	"bytes"
	"context"
	"html"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"

	migrations "github.com/KarynaY0/SignFlow/db"
	"github.com/KarynaY0/SignFlow/internal/config"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/email"
	"github.com/KarynaY0/SignFlow/internal/handlers"
	"github.com/KarynaY0/SignFlow/internal/session"
	"github.com/KarynaY0/SignFlow/internal/storage"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type captureMailer struct {
	mu   sync.Mutex
	msgs []email.Message
}

func (c *captureMailer) Send(_ context.Context, m email.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, m)
	return nil
}

func (c *captureMailer) linkFor(t *testing.T, to string) string {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	re := regexp.MustCompile(`http://\S+/sign/[A-Za-z0-9_-]+`)
	for i := len(c.msgs) - 1; i >= 0; i-- {
		if c.msgs[i].To == to {
			if l := re.FindString(c.msgs[i].Text); l != "" {
				return l
			}
		}
	}
	t.Fatalf("no signing link emailed to %s", to)
	return ""
}

type env struct {
	t      *testing.T
	srv    *httptest.Server
	pool   *pgxpool.Pool
	q      *db.Queries
	dir    string
	mailer *captureMailer
}

func setup(t *testing.T) *env {
	dsn := os.Getenv("SIGNFLOW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SIGNFLOW_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()

	sqlDB, err := goose.OpenDBWithDriver("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	_ = goose.SetDialect("postgres")
	if err := goose.Up(sqlDB, "migrations"); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	_ = sqlDB.Close()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	dir := t.TempDir()
	store, err := storage.NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	cfg := config.Config{Env: "dev", Port: "0", BaseURL: "http://localhost", SessionSecret: "test-secret",
		EmailSender: "console", UploadDir: dir, MaxUploadBytes: 1 << 20}
	mailer := &captureMailer{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := handlers.New(cfg, pool, q, session.NewManager(q, false), mailer, store, log)

	key := make([]byte, 32)
	srv := httptest.NewServer(h.Router(fstest.MapFS{}, key))
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, pool: pool, q: q, dir: dir, mailer: mailer}
}

func (e *env) client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

var metaRe = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

func (e *env) get(c *http.Client, path string) (int, string, string) {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	tok := ""
	if m := metaRe.FindStringSubmatch(body); m != nil {
		tok = html.UnescapeString(m[1])
	}
	return resp.StatusCode, body, tok
}

// post fetches a page first to obtain a CSRF cookie+token, then posts the form
// to path with the token in the X-CSRF-Token header.
func (e *env) post(c *http.Client, tokenPage, path string, form url.Values) (int, string) {
	e.t.Helper()
	_, _, tok := e.get(c, tokenPage)
	req, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", tok)
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *env) register(c *http.Client, mail string) {
	e.t.Helper()
	code, body := e.post(c, "/register", "/register", url.Values{"email": {mail}, "password": {"password123"}, "confirm": {"password123"}})
	if code != 200 && code != 303 {
		e.t.Fatalf("register %s: %d %s", mail, code, body)
	}
	if code, _, _ := e.get(c, "/dashboard"); code != 200 {
		// Register may not auto-login; do it explicitly.
		code, body := e.post(c, "/login", "/login", url.Values{"email": {mail}, "password": {"password123"}})
		if code != 200 {
			e.t.Fatalf("login: %d %s", code, body)
		}
	}
}

func (e *env) upload(c *http.Client, name string, content []byte) db.Document {
	e.t.Helper()
	_, _, tok := e.get(c, "/dashboard")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", name)
	_, _ = fw.Write(content)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", e.srv.URL+"/documents", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", tok)
	req.Header.Set("HX-Request", "true")
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		e.t.Fatalf("upload: %d", resp.StatusCode)
	}
	var doc db.Document
	err = e.pool.QueryRow(context.Background(),
		`SELECT id, owner_id, filename, content_type, size, file_hash, storage_key, status, created_at
		 FROM documents WHERE filename=$1 ORDER BY created_at DESC LIMIT 1`, name).
		Scan(&doc.ID, &doc.OwnerID, &doc.Filename, &doc.ContentType, &doc.Size, &doc.FileHash, &doc.StorageKey, &doc.Status, &doc.CreatedAt)
	if err != nil {
		e.t.Fatal(err)
	}
	return doc
}

func uid(u pgtype.UUID) string {
	b := u.Bytes
	return strings.ToLower(strings.Join([]string{
		hexs(b[0:4]), hexs(b[4:6]), hexs(b[6:8]), hexs(b[8:10]), hexs(b[10:16])}, "-"))
}
func hexs(b []byte) string {
	const d = "0123456789abcdef"
	o := make([]byte, 0, len(b)*2)
	for _, x := range b {
		o = append(o, d[x>>4], d[x&15])
	}
	return string(o)
}

func (e *env) events(doc db.Document) []db.AuditEvent {
	e.t.Helper()
	evs, err := e.q.ListAuditEventsByDocument(context.Background(), doc.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return evs
}

func types(evs []db.AuditEvent) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = ev.EventType
	}
	return out
}

func (e *env) count(doc db.Document, typ string) int {
	n := 0
	for _, ev := range e.events(doc) {
		if ev.EventType == typ {
			n++
		}
	}
	return n
}

func mustContain(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("response missing %q", p)
		}
	}
}

const caveatMarker = "tamper-evident notes"

func (e *env) invite(owner *http.Client, doc db.Document, emails ...string) {
	e.t.Helper()
	code, body := e.post(owner, "/documents/"+uid(doc.ID), "/documents/"+uid(doc.ID)+"/invite",
		url.Values{"emails": {strings.Join(emails, "\n")}})
	if code != 200 {
		e.t.Fatalf("invite: %d %s", code, body)
	}
}

func TestSigningLifecycle(t *testing.T) {
	e := setup(t)
	owner := e.client()
	e.register(owner, "owner@example.com")

	// healthz pings the database.
	if code, body, _ := e.get(e.client(), "/healthz"); code != 200 || body != "ok" {
		t.Fatalf("healthz = %d %q", code, body)
	}

	doc := e.upload(owner, "contract.txt", []byte("the quick brown fox"))
	e.invite(owner, doc, "alice@example.com", "bob@example.com")
	aliceLink := e.mailer.linkFor(t, "alice@example.com")
	bobLink := e.mailer.linkFor(t, "bob@example.com")
	alicePath := strings.TrimPrefix(aliceLink, "http://localhost")
	bobPath := strings.TrimPrefix(bobLink, "http://localhost")
	alice, bob := e.client(), e.client()
	blob := filepath.Join(e.dir, doc.StorageKey)
	orig, _ := os.ReadFile(blob)

	t.Run("V11 mangled token is a 404 SignInvalid with the caveat", func(t *testing.T) {
		code, body, _ := e.get(e.client(), "/sign/not-a-real-token")
		if code != 404 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "not found", caveatMarker)
	})

	t.Run("V1 pending signer sees green banner, form, decline, download, caveat", func(t *testing.T) {
		code, body, _ := e.get(alice, alicePath)
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "Integrity verified", "contract.txt", "/download", `name="name"`, `name="reason"`, "Decline", caveatMarker)
		if strings.Contains(body, "TAMPER") {
			t.Error("untouched file must not warn")
		}
		if e.count(doc, "document.viewed") != 1 {
			t.Errorf("a pending signer opening the link must audit 'viewed': %v", types(e.events(doc)))
		}
	})

	t.Run("signer download streams the file", func(t *testing.T) {
		code, body, _ := e.get(alice, alicePath+"/download")
		if code != 200 || body != "the quick brown fox" {
			t.Fatalf("download = %d %q", code, body)
		}
	})

	t.Run("V5 tamper shows red banner on owner page and audits tamper_detected", func(t *testing.T) {
		if err := os.WriteFile(blob, append(append([]byte{}, orig...), '!'), 0o600); err != nil {
			t.Fatal(err)
		}
		_, body, _ := e.get(owner, "/documents/"+uid(doc.ID))
		mustContain(t, body, "TAMPER DETECTED", "recorded at upload", "file right now", "audit-security")
		if e.count(doc, "tamper_detected") < 1 {
			t.Error("tamper_detected not audited")
		}
	})

	var tamperedHash string
	t.Run("V7 signing a TAMPERED document is allowed and records the altered hash", func(t *testing.T) {
		code, body := e.post(alice, alicePath, alicePath, url.Values{"name": {"Alice Anderson"}})
		if code != 200 {
			t.Fatalf("sign status %d: %s", code, body)
		}
		mustContain(t, body, "You've signed", "TAMPER DETECTED", caveatMarker)
		signers, _ := e.q.ListSignersByDocument(context.Background(), doc.ID)
		for _, s := range signers {
			if s.Email == "alice@example.com" {
				if s.SignedDocHash == nil || *s.SignedDocHash == doc.FileHash {
					t.Fatalf("must record the ALTERED hash, not file_hash: %v", s.SignedDocHash)
				}
				tamperedHash = *s.SignedDocHash
			}
		}
	})

	t.Run("V6 restoring the file turns the banner green again; roster flags '⚠ differs'", func(t *testing.T) {
		if err := os.WriteFile(blob, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		_, body, _ := e.get(owner, "/documents/"+uid(doc.ID))
		mustContain(t, body, "Integrity verified", "⚠ differs", "Signed as", "Signed at", "Hash signed", "Alice Anderson", "1 of 2 signed")
		if tamperedHash == "" {
			t.Error("tampered hash not captured")
		}
	})

	t.Run("V3 re-POST and reload keep the signed state; 0 rows; no second signature", func(t *testing.T) {
		code, body := e.post(alice, alicePath, alicePath, url.Values{"name": {"Mallory"}})
		if code != 200 {
			t.Fatalf("repeat sign must not error, got %d", code)
		}
		mustContain(t, body, "You've signed", "Alice Anderson")
		if strings.Contains(body, "Mallory") {
			t.Error("a spent token must not overwrite the signature")
		}
		if e.count(doc, "bad_token") != 1 {
			t.Errorf("repeat-sign attempt must be audited as bad_token: %v", types(e.events(doc)))
		}
		if _, body, _ := e.get(alice, alicePath); !strings.Contains(body, "You've signed") {
			t.Error("reload must show signed state")
		}
	})

	t.Run("V4 last signature completes the document in the same transaction", func(t *testing.T) {
		code, body := e.post(bob, bobPath, bobPath, url.Values{"name": {"Bob Brown"}})
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "You've signed", "Integrity verified")
		d, _ := e.q.GetDocument(context.Background(), doc.ID)
		if d.Status != "completed" {
			t.Fatalf("document status = %s", d.Status)
		}
		evs := e.events(doc)
		n := len(evs)
		last, prev := evs[n-1], evs[n-2]
		if last.EventType != "document.completed" || last.ActorType != "system" || prev.EventType != "document.signed" {
			t.Fatalf("expected signed then completed(system), got %v", types(evs))
		}
		if !last.CreatedAt.Time.Equal(prev.CreatedAt.Time) {
			t.Error("signed + completed must share one transaction timestamp")
		}
		if *last.Seq <= *prev.Seq {
			t.Error("seq must give a stable total order")
		}
		_, ownerBody, _ := e.get(owner, "/documents/"+uid(doc.ID))
		mustContain(t, ownerBody, "2 of 2 signed", "Completed")
	})

	t.Run("CAP-07 FSM-02 completed is terminal: no later decline changes anything", func(t *testing.T) {
		code, body := e.post(bob, bobPath, bobPath+"/decline", url.Values{"reason": {"too late"}})
		if code != 200 || !strings.Contains(body, "You've signed") {
			t.Fatalf("got %d, want terminal signed state", code)
		}
		if d, _ := e.q.GetDocument(context.Background(), doc.ID); d.Status != "completed" {
			t.Error("completed document must stay completed")
		}
	})

	t.Run("V9 audit_events is append-only (UPDATE, DELETE, TRUNCATE)", func(t *testing.T) {
		for _, stmt := range []string{
			`UPDATE audit_events SET message='x'`,
			`DELETE FROM audit_events`,
			`TRUNCATE audit_events`,
		} {
			_, err := e.pool.Exec(context.Background(), stmt)
			if err == nil || !strings.Contains(err.Error(), "audit_events is append-only") {
				t.Errorf("%s: want append-only error, got %v", stmt, err)
			}
		}
	})

	t.Run("owner scoping: anonymous and other owners get no access", func(t *testing.T) {
		anon := e.client()
		anon.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, _ := anon.Get(e.srv.URL + "/documents/" + uid(doc.ID))
		if resp.StatusCode != 303 {
			t.Errorf("anonymous owner page = %d, want redirect to login", resp.StatusCode)
		}
		resp.Body.Close()
		mallory := e.client()
		e.register(mallory, "mallory@example.com")
		for _, p := range []string{"", "/download", "/audit.json"} {
			if code, _, _ := e.get(mallory, "/documents/"+uid(doc.ID)+p); code != 404 {
				t.Errorf("other owner GET %q = %d, want 404 (never 403)", p, code)
			}
		}
	})

	t.Run("stretch: owner audit.json", func(t *testing.T) {
		code, body, _ := e.get(owner, "/documents/"+uid(doc.ID)+"/audit.json")
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "document.uploaded", "document.sent", "document.signed", "document.completed", "bad_token", "tamper_detected")
	})
}

func TestDraftDeleteKeepsAuditRows(t *testing.T) {
	e := setup(t)
	owner := e.client()
	e.register(owner, "owner@example.com")
	doc := e.upload(owner, "notes.txt", []byte("hello world!"))

	if got := e.events(doc); len(got) != 1 || got[0].Message != `Uploaded "notes.txt" (12 B, SHA-256 `+doc.FileHash[:8]+`…)` {
		t.Fatalf("upload audit = %+v", got)
	}
	code, _ := e.post(owner, "/documents/"+uid(doc.ID), "/documents/"+uid(doc.ID)+"/delete", url.Values{})
	if code != 200 {
		t.Fatalf("delete status %d", code)
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM documents WHERE id=$1`, doc.ID).Scan(&n)
	if n != 0 {
		t.Error("document row must be gone")
	}
	evs := e.events(doc)
	if len(evs) != 2 || evs[0].EventType != "document.uploaded" || evs[1].EventType != "document.deleted" ||
		evs[1].Message != `Deleted draft "notes.txt"` || evs[1].ActorLabel != "owner@example.com" {
		t.Fatalf("V10: audit rows must survive deletion, got %+v", evs)
	}
	if _, err := os.Stat(filepath.Join(e.dir, doc.StorageKey)); !os.IsNotExist(err) {
		t.Error("blob must be removed after the delete commits")
	}
}

func TestSentDocumentCannotBeDeleted(t *testing.T) {
	e := setup(t)
	owner := e.client()
	e.register(owner, "owner@example.com")
	doc := e.upload(owner, "a.txt", []byte("abc"))
	e.invite(owner, doc, "s@example.com")
	code, _ := e.post(owner, "/documents/"+uid(doc.ID), "/documents/"+uid(doc.ID)+"/delete", url.Values{})
	if code != 422 {
		t.Fatalf("deleting a sent document = %d, want 422", code)
	}
	if e.count(doc, "document.deleted") != 0 {
		t.Error("refused delete must not be audited as done")
	}
}

func TestDeclineCapstone(t *testing.T) {
	e := setup(t)
	owner := e.client()
	e.register(owner, "owner@example.com")
	doc := e.upload(owner, "deal.txt", []byte("terms and conditions"))
	e.invite(owner, doc, "alice@example.com", "bob@example.com")
	ap := strings.TrimPrefix(e.mailer.linkFor(t, "alice@example.com"), "http://localhost")
	bp := strings.TrimPrefix(e.mailer.linkFor(t, "bob@example.com"), "http://localhost")
	alice, bob := e.client(), e.client()

	t.Run("decline needs a reason", func(t *testing.T) {
		code, body := e.post(alice, ap, ap+"/decline", url.Values{"reason": {"   "}})
		if code != 422 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "reason", caveatMarker)
		if d, _ := e.q.GetDocument(context.Background(), doc.ID); d.Status != "sent" {
			t.Error("rejected decline must not change the document")
		}
	})

	t.Run("mangled token cannot decline (404)", func(t *testing.T) {
		code, _ := e.post(alice, ap, "/sign/"+strings.Repeat("x", 43)+"/decline", url.Values{"reason": {"x"}})
		if code != 404 {
			t.Fatalf("status %d, want 404", code)
		}
	})

	t.Run("V15 signer declines: doc declined, audit with reason, terminal view", func(t *testing.T) {
		code, body := e.post(alice, ap, ap+"/decline", url.Values{"reason": {"The price is wrong"}})
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		mustContain(t, body, "You declined to sign", "The price is wrong", caveatMarker)

		d, _ := e.q.GetDocument(context.Background(), doc.ID)
		if d.Status != "declined" {
			t.Fatalf("document status = %s, want declined", d.Status)
		}
		var ev *db.AuditEvent
		for _, x := range e.events(doc) {
			if x.EventType == "document.declined" {
				x := x
				ev = &x
			}
		}
		if ev == nil {
			t.Fatalf("no document.declined event: %v", types(e.events(doc)))
		}
		if ev.ActorType != "signer" || ev.ActorLabel != "alice@example.com" || !ev.ActorSignerID.Valid ||
			!strings.Contains(ev.Message, "The price is wrong") {
			t.Errorf("declined event = %+v", ev)
		}
	})

	t.Run("CAP-10 returning declined signer sees their declined state", func(t *testing.T) {
		_, body, _ := e.get(alice, ap)
		mustContain(t, body, "You declined to sign", "The price is wrong", caveatMarker)
	})

	t.Run("CAP-07 sign-after-decline and second decline change 0 rows, no error", func(t *testing.T) {
		code, body := e.post(alice, ap, ap, url.Values{"name": {"Alice Anderson"}})
		if code != 200 || !strings.Contains(body, "You declined to sign") {
			t.Fatalf("sign after decline: %d", code)
		}
		code, body = e.post(alice, ap, ap+"/decline", url.Values{"reason": {"different reason"}})
		if code != 200 || strings.Contains(body, "different reason") {
			t.Fatalf("second decline must not overwrite the reason: %d", code)
		}
		signers, _ := e.q.ListSignersByDocument(context.Background(), doc.ID)
		for _, s := range signers {
			if s.Email == "alice@example.com" && (s.Status != "declined" || s.SignedName != nil || *s.DeclineReason != "The price is wrong") {
				t.Errorf("alice row changed: %+v", s)
			}
		}
	})

	t.Run("CAP-08 other pending signer can no longer sign: request closed", func(t *testing.T) {
		_, body, _ := e.get(bob, bp)
		mustContain(t, body, "closed", caveatMarker)
		code, body := e.post(bob, bp, bp, url.Values{"name": {"Bob Brown"}})
		if code != 200 || !strings.Contains(body, "closed") {
			t.Fatalf("bob sign on declined doc: %d", code)
		}
		signers, _ := e.q.ListSignersByDocument(context.Background(), doc.ID)
		for _, s := range signers {
			if s.Email == "bob@example.com" && (s.Status != "pending" || s.SignedName != nil) {
				t.Errorf("bob must stay pending/unsigned: %+v", s)
			}
		}
		if d, _ := e.q.GetDocument(context.Background(), doc.ID); d.Status != "declined" {
			t.Errorf("declined document must never become completed, got %s", d.Status)
		}
	})

	t.Run("CAP-11 owner sees decline, reason, banner and audit event", func(t *testing.T) {
		_, body, _ := e.get(owner, "/documents/"+uid(doc.ID))
		mustContain(t, body, "Declined", "The price is wrong", "declined to sign")
	})

	t.Run("audit survives document deletion semantics: no FK on audit rows", func(t *testing.T) {
		var fks int
		_ = e.pool.QueryRow(context.Background(),
			`SELECT count(*) FROM pg_constraint WHERE conrelid='audit_events'::regclass AND contype='f'`).Scan(&fks)
		if fks != 0 {
			t.Errorf("audit_events must have no foreign keys, found %d", fks)
		}
	})
}

func TestExpiredLink(t *testing.T) {
	e := setup(t)
	owner := e.client()
	e.register(owner, "owner@example.com")
	doc := e.upload(owner, "x.txt", []byte("xyz"))
	e.invite(owner, doc, "late@example.com")
	p := strings.TrimPrefix(e.mailer.linkFor(t, "late@example.com"), "http://localhost")
	if _, err := e.pool.Exec(context.Background(), `UPDATE signers SET expires_at = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	c := e.client()
	code, body, _ := e.get(c, p)
	if code != 410 {
		t.Fatalf("expired GET = %d", code)
	}
	mustContain(t, body, "expired", caveatMarker)
	code, _ = e.post(c, p, p, url.Values{"name": {"Late Person"}})
	if code != 410 {
		t.Fatalf("expired POST = %d", code)
	}
	if e.count(doc, "bad_token") != 1 {
		t.Errorf("expired attempt must be audited: %v", types(e.events(doc)))
	}
	if n, _ := e.q.CountPendingSigners(context.Background(), doc.ID); n != 1 {
		t.Error("an expired link must not sign")
	}
}
