package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/gorilla/csrf"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KarynaY0/SignFlow/internal/config"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/email"
	"github.com/KarynaY0/SignFlow/internal/session"
	"github.com/KarynaY0/SignFlow/internal/storage"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// Handlers holds the shared dependencies of every HTTP handler.
type Handlers struct {
	Cfg      config.Config
	Pool     *pgxpool.Pool // transactions only; normal reads/writes use Queries
	Queries  *db.Queries
	Sessions *session.Manager
	Mailer   email.Sender
	Store    storage.Store
	Log      *slog.Logger
}

func New(cfg config.Config, pool *pgxpool.Pool, queries *db.Queries, sessions *session.Manager,
	mailer email.Sender, store storage.Store, log *slog.Logger) *Handlers {
	return &Handlers{
		Cfg: cfg, Pool: pool, Queries: queries, Sessions: sessions,
		Mailer: mailer, Store: store, Log: log,
	}
}

// Home shows the landing page; signed-in users go straight to the dashboard.
func (h *Handlers) Home(w http.ResponseWriter, r *http.Request) {
	if _, ok := UserFrom(r.Context()); ok {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	count, err := h.Queries.CountUsers(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	render(w, r, http.StatusOK, web.Home(h.nav(r), count))
}

// Health pings the database: 200 "ok" when healthy, 503 when it is unreachable.
func (h *Handlers) Health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := h.Queries.CountUsers(ctx); err != nil {
		h.Log.Error("health check failed", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unhealthy"))
		return
	}
	_, _ = w.Write([]byte("ok"))
}

// serverError logs the real error and sends a generic 500 (never leaks err).
func (h *Handlers) serverError(w http.ResponseWriter, r *http.Request, err error) {
	h.Log.Error("server error", "method", r.Method, "path", r.URL.Path, "err", err)
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}

// nav builds the layout's view of the current visitor, including the CSRF
// token that forms and the <meta> tag must carry.
func (h *Handlers) nav(r *http.Request) web.Nav {
	n := web.Nav{CSRFToken: csrf.Token(r)}
	if u, ok := UserFrom(r.Context()); ok {
		n.LoggedIn = true
		n.Email = u.Email
	}
	return n
}
