package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/KarynaY0/SignFlow/internal/auth"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/email"
	"github.com/KarynaY0/SignFlow/internal/web"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	msgInvalidEmail   = "Please enter a valid email address."
	msgMismatch       = "Passwords do not match."
	msgPasswordLength = "Password must be between 8 and 64 characters."
	msgEmailTaken     = "That email is already registered."
	msgInvalidLogin   = "Invalid email or password."
	maxFormBytes      = 1 << 16
)

func (h *Handlers) RegisterForm(w http.ResponseWriter, r *http.Request) {
	render(w, r, http.StatusOK, web.Register(h.nav(r), "", ""))
}

func (h *Handlers) Register(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	email := normalizeEmail(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("confirm")

	// Re-render with the submitted email (never the passwords).
	fail := func(msg string) {
		render(w, r, http.StatusUnprocessableEntity, web.Register(h.nav(r), email, msg))
	}

	if !validEmail(email) {
		fail(msgInvalidEmail)
		return
	}
	if password != confirm {
		fail(msgMismatch)
		return
	}
	hash, err := auth.HashPassword(password)
	if errors.Is(err, auth.ErrPasswordLength) {
		fail(msgPasswordLength)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	_, err = h.Queries.GetUserByEmail(r.Context(), email)
	if err == nil {
		fail(msgEmailTaken)
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		h.serverError(w, r, err)
		return
	}

	user, err := h.Queries.CreateUser(r.Context(), db.CreateUserParams{Email: email, PasswordHash: hash})
	if isUniqueViolation(err) { // lost a race with a concurrent signup
		fail(msgEmailTaken)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	if err := h.Sessions.Create(r.Context(), w, user.ID); err != nil {
		h.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handlers) LoginForm(w http.ResponseWriter, r *http.Request) {
	render(w, r, http.StatusOK, web.Login(h.nav(r), "", ""))
}

func (h *Handlers) Login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	email := normalizeEmail(r.PostFormValue("email"))
	pw := r.PostFormValue("password")

	// One message for every credential failure: no account enumeration.
	invalid := func() {
		render(w, r, http.StatusUnprocessableEntity, web.Login(h.nav(r), email, msgInvalidLogin))
	}

	user, err := h.Queries.GetUserByEmail(r.Context(), email)
	if errors.Is(err, pgx.ErrNoRows) {
		// Burn comparable time so response latency doesn't reveal whether the email exists.
		auth.CheckPassword(dummyHash, pw)
		invalid()
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if !auth.CheckPassword(user.PasswordHash, pw) {
		invalid()
		return
	}

	if err := h.Sessions.Create(r.Context(), w, user.ID); err != nil {
		h.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handlers) Logout(w http.ResponseWriter, r *http.Request) {
	if err := h.Sessions.Destroy(r.Context(), w, r); err != nil {
		h.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// dummyHash is a valid cost-12 bcrypt hash used only to equalise timing for unknown emails.
var dummyHash, _ = auth.HashPassword("timing-equaliser-not-a-real-password")

// resetTTL is how long a password-reset link stays valid.
const resetTTL = time.Hour

// ForgotForm renders the "enter your email" page.
func (h *Handlers) ForgotForm(w http.ResponseWriter, r *http.Request) {
	render(w, r, http.StatusOK, web.Forgot(h.nav(r), false, ""))
}

// Forgot always renders the same confirmation, whether or not the account
// exists, and only does real work (token + email) when it does. Unknown emails
// produce no email, no log output, and an identical response.
func (h *Handlers) Forgot(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	addr := normalizeEmail(r.PostFormValue("email"))
	if validEmail(addr) {
		h.sendResetLink(r.Context(), addr)
	}
	render(w, r, http.StatusOK, web.Forgot(h.nav(r), true, addr))
}

// sendResetLink is a silent no-op for unknown emails. Failures are logged but
// never surfaced to the client (that would leak existence).
func (h *Handlers) sendResetLink(ctx context.Context, addr string) {
	user, err := h.Queries.GetUserByEmail(ctx, addr)
	if errors.Is(err, pgx.ErrNoRows) {
		return
	}
	if err != nil {
		h.Log.Error("forgot: look up user", "err", err)
		return
	}

	raw, hash, err := auth.GenerateToken()
	if err != nil {
		h.Log.Error("forgot: generate token", "err", err)
		return
	}
	err = h.Queries.CreatePasswordReset(ctx, db.CreatePasswordResetParams{
		UserID:    user.ID,
		TokenHash: hash, // only the hash is stored
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(resetTTL).UTC(), Valid: true},
	})
	if err != nil {
		h.Log.Error("forgot: store token", "err", err)
		return
	}

	link := h.Cfg.BaseURL + "/reset/" + raw
	text := fmt.Sprintf("Someone requested a password reset for your SignFlow account.\n\n"+
		"Reset your password (link valid for 1 hour):\n%s\n\n"+
		"If this wasn't you, you can safely ignore this email.\n", link)
	html := fmt.Sprintf("<p>Someone requested a password reset for your SignFlow account.</p>"+
		"<p><a href=%q>Reset your password</a> (link valid for 1 hour).</p>"+
		"<p>If this wasn't you, you can safely ignore this email.</p>", link)
	if err := h.Mailer.Send(ctx, email.Message{
		To: addr, Subject: "Reset your SignFlow password", HTML: html, Text: text,
	}); err != nil {
		h.Log.Error("forgot: send email", "err", err)
	}
}

// validReset resolves the {token} URL param to a fresh, unexpired reset row.
// The SQL enforces used_at IS NULL AND expires_at > now().
func (h *Handlers) validReset(r *http.Request) (db.PasswordResetToken, string, bool, error) {
	token := chiURLParam(r, "token")
	pr, err := h.Queries.GetValidPasswordReset(r.Context(), auth.HashToken(token))
	if errors.Is(err, pgx.ErrNoRows) {
		return db.PasswordResetToken{}, token, false, nil
	}
	if err != nil {
		return db.PasswordResetToken{}, token, false, err
	}
	return pr, token, true, nil
}

func (h *Handlers) ResetForm(w http.ResponseWriter, r *http.Request) {
	_, token, ok, err := h.validReset(r)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if !ok {
		render(w, r, http.StatusOK, web.ResetInvalid(h.nav(r)))
		return
	}
	render(w, r, http.StatusOK, web.ResetPassword(h.nav(r), token, ""))
}

func (h *Handlers) Reset(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	pr, token, ok, err := h.validReset(r)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if !ok {
		render(w, r, http.StatusOK, web.ResetInvalid(h.nav(r)))
		return
	}

	fail := func(msg string) {
		render(w, r, http.StatusUnprocessableEntity, web.ResetPassword(h.nav(r), token, msg))
	}
	password, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")
	if password != confirm {
		fail(msgMismatch)
		return
	}
	hash, err := auth.HashPassword(password)
	if errors.Is(err, auth.ErrPasswordLength) {
		fail(msgPasswordLength)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	// One transaction: either the password changes AND every old credential
	// dies, or nothing happens. Order matters and is part of the contract.
	ctx := r.Context()
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background()) // no-op after Commit
	q := h.Queries.WithTx(tx)

	if err := q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{PasswordHash: hash, ID: pr.UserID}); err != nil {
		h.serverError(w, r, err)
		return
	}
	n, err := q.MarkPasswordResetUsed(ctx, pr.ID) // this token: spent
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 { // a concurrent request spent it first
		render(w, r, http.StatusOK, web.ResetInvalid(h.nav(r)))
		return
	}
	if err := q.InvalidateUserPasswordResets(ctx, pr.UserID); err != nil { // all OTHER outstanding tokens
		h.serverError(w, r, err)
		return
	}
	if err := q.DeleteSessionsForUser(ctx, pr.UserID); err != nil { // log out EVERY device
		h.serverError(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}

	h.Log.Info("password reset completed", "user_id", uuidString(pr.UserID))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
