package handlers

import (
	"errors"
	"net/http"

	"github.com/KarynaY0/SignFlow/internal/auth"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/web"

	"github.com/jackc/pgx/v5"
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

func (h *Handlers) Dashboard(w http.ResponseWriter, r *http.Request) {
	render(w, r, http.StatusOK, web.Dashboard(h.nav(r)))
}

// dummyHash is a valid cost-12 bcrypt hash used only to equalise timing for unknown emails.
var dummyHash, _ = auth.HashPassword("timing-equaliser-not-a-real-password")
