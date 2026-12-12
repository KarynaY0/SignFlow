// Package session implements server-side sessions: the browser holds an opaque
// random token, the database holds only its SHA-256 hash.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
)

const (
	CookieName = "signflow_session"
	// Lifetime is how long a session lives. Cookie Expires == DB expires_at.
	Lifetime = 30 * 24 * time.Hour
)

// ErrNoSession means the request has no valid (present, known, unexpired) session.
var ErrNoSession = errors.New("no session")

type Manager struct {
	queries *db.Queries
	secure  bool
}

func NewManager(q *db.Queries, secure bool) *Manager {
	return &Manager{queries: q, secure: secure}
}

// Create mints a session for userID and sets the cookie on w.
func (m *Manager) Create(ctx context.Context, w http.ResponseWriter, userID pgtype.UUID) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := hex.EncodeToString(raw)
	expires := time.Now().Add(Lifetime).UTC().Truncate(time.Second)

	err := m.queries.CreateSession(ctx, db.CreateSessionParams{
		TokenHash: hashToken(token),
		UserID:    userID,
		ExpiresAt: pgtype.Timestamptz{Time: expires, Valid: true},
	})
	if err != nil {
		return err
	}
	http.SetCookie(w, m.cookie(token, expires))
	return nil
}

// User resolves the request's cookie to a user. A missing cookie, unknown
// token, or expired session all return ErrNoSession (not a DB failure).
func (m *Manager) User(ctx context.Context, r *http.Request) (db.User, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return db.User{}, ErrNoSession
	}
	row, err := m.queries.GetUserBySessionToken(ctx, hashToken(c.Value))
	if errors.Is(err, pgx.ErrNoRows) {
		return db.User{}, ErrNoSession
	}
	if err != nil {
		return db.User{}, err
	}
	return row.User, nil
}

// Destroy deletes the session row (if any) and expires the cookie.
func (m *Manager) Destroy(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	http.SetCookie(w, m.cookie("", time.Unix(0, 0)))
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	return m.queries.DeleteSession(ctx, hashToken(c.Value))
}

func (m *Manager) cookie(value string, expires time.Time) *http.Cookie {
	ck := &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,                 // JS can't read it
		Secure:   m.secure,             // true in production, false in dev
		SameSite: http.SameSiteLaxMode, // not sent on cross-site POSTs
	}
	if value == "" {
		ck.MaxAge = -1
	}
	return ck
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
