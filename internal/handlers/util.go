package handlers

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/db"
)

// isUniqueViolation reports whether err is a Postgres unique-constraint error (23505).
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// normalizeEmail trims and lowercases, so lookups and storage agree.
func normalizeEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// validEmail accepts a plain address like "you@example.com" (no display name).
func validEmail(s string) bool {
	if s == "" || len(s) > 254 {
		return false
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s {
		return false
	}
	at := strings.LastIndex(s, "@")
	return at > 0 && strings.Contains(s[at+1:], ".")
}

// chiURLParam wraps chi.URLParam so handlers don't import chi directly.
func chiURLParam(r *http.Request, key string) string {
	return chi.URLParam(r, key)
}

// parseUUID parses the canonical 36-char form only; anything else is "not found".
func parseUUID(s string) (pgtype.UUID, bool) {
	var u pgtype.UUID
	if len(s) != 36 {
		return u, false
	}
	if err := u.Scan(s); err != nil || !u.Valid {
		return pgtype.UUID{}, false
	}
	return u, true
}

// uuidString formats a pgtype.UUID as the canonical hyphenated string.
func uuidString(u pgtype.UUID) string {
	b := u.Bytes
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, x := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hexd[x>>4], hexd[x&0x0f])
	}
	return string(out)
}

// mustUser returns the signed-in user. It is only called behind RequireAuth,
// so a missing user is a programming error, not a client error.
func mustUser(r *http.Request) db.User {
	u, ok := UserFrom(r.Context())
	if !ok {
		panic("handlers: mustUser called without an authenticated user")
	}
	return u
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }
