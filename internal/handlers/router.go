package handlers

import (
	"io/fs"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/gorilla/csrf"
)

// Router builds the application's routes. staticFS is the embedded asset tree,
// served under /static/. csrfKey must be exactly 32 bytes.
func (h *Handlers) Router(staticFS fs.FS, csrfKey []byte) http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)    // one log line per request
	r.Use(middleware.Recoverer) // panic -> 500, server survives

	// CSRF has two independent halves, and BOTH must pass: (1) a secret token
	// (cookie + form field/header) and (2) an Origin/Referer same-origin check.
	// gorilla/csrf assumes HTTPS, so on plain http://localhost the second half
	// would reject every POST ("referer not supplied") before the token is even
	// looked at. In non-prod ONLY, mark requests as plaintext to relax that
	// origin check. The token check stays fully active in every environment.
	// This MUST be registered before csrf.Protect, and is never applied in prod.
	if !h.Cfg.IsProd() {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				next.ServeHTTP(w, csrf.PlaintextHTTPRequest(req))
			})
		})
	}
	r.Use(csrf.Protect(
		csrfKey,
		csrf.Secure(h.Cfg.IsProd()),
		csrf.Path("/"),
		csrf.SameSite(csrf.SameSiteLaxMode),
		csrf.FieldName("gorilla.csrf.Token"),
	))

	r.Use(h.LoadUser) // annotate every request with the current user

	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))

	r.Get("/", h.Home)
	r.Get("/healthz", h.Health)

	r.Get("/register", h.RegisterForm)
	r.Post("/register", h.Register)
	r.Get("/login", h.LoginForm)
	r.Post("/login", h.Login)
	r.Post("/logout", h.Logout)

	// Password reset (lesson 7): public.
	r.Get("/forgot", h.ForgotForm)
	r.Post("/forgot", h.Forgot)
	r.Get("/reset/{token}", h.ResetForm)
	r.Post("/reset/{token}", h.Reset)

	// Signing (lessons 11 and 15): PUBLIC, deliberately outside the auth group.
	// The token in the URL is the entire authorization; no document id is ever
	// carried in the request.
	r.Get("/sign/{token}", h.SignPage)
	r.Post("/sign/{token}", h.Sign)
	r.Post("/sign/{token}/decline", h.Decline)
	r.Get("/sign/{token}/download", h.SignDownload)

	// Team invitation landing page: public GET so a logged-out invitee sees what
	// to do. Accepting (POST) needs a session and lives in the auth group.
	r.Get("/teams/join/{token}", h.JoinPage)

	r.Group(func(pr chi.Router) {
		pr.Use(h.RequireAuth)
		pr.Get("/dashboard", h.Dashboard)

		pr.Post("/documents", h.UploadDocument)
		pr.Get("/documents/{id}", h.ViewDocument)
		pr.Get("/documents/{id}/download", h.DownloadDocument)
		pr.Post("/documents/{id}/delete", h.DeleteDocument)
		pr.Post("/documents/{id}/invite", h.InviteSigners)
		pr.Get("/documents/{id}/audit.json", h.AuditJSON)
		pr.Post("/documents/{id}/share", h.ShareDocument)

		// Teams. Static "/teams/join/..." is matched before "/teams/{id}".
		pr.Get("/teams", h.TeamsPage)
		pr.Post("/teams", h.CreateTeam)
		pr.Post("/teams/join/{token}", h.JoinAccept)
		pr.Get("/teams/{id}", h.TeamDetail)
		pr.Post("/teams/{id}/invite", h.InviteTeamMember)
		pr.Post("/teams/{id}/invites/{inviteID}/revoke", h.RevokeTeamInvite)
		pr.Post("/teams/{id}/members/{userID}/remove", h.RemoveTeamMember)
		pr.Post("/teams/{id}/leave", h.LeaveTeam)
		pr.Post("/teams/{id}/delete", h.DeleteTeam)
	})

	return r
}
