package handlers

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/KarynaY0/SignFlow/internal/auth"
	"github.com/KarynaY0/SignFlow/internal/db"
	"github.com/KarynaY0/SignFlow/internal/email"
	"github.com/KarynaY0/SignFlow/internal/web"
)

// Teams: shared workspaces.
//
// OWNERSHIP MODEL. A document is always OWNED by its uploader. A team only
// grants ACCESS, and only to documents the uploader chose to share with it. So
// every pre-existing owner-scoped rule still holds, and "leaving" a team simply
// ends the sharing you granted.
//
// ROLES (exactly one owner per team, enforced by a partial unique index):
//
//	owner   manage members + invitations, delete the team, delete drafts of
//	        documents shared with the team
//	member  view / download / read the audit trail of shared documents and send
//	        shared drafts for signature; can leave
//
// A non-member gets 404 for everything about a team (a foreign team is
// indistinguishable from a missing one). A member who lacks the role gets 403.

const (
	teamInviteTTL    = 7 * 24 * time.Hour
	maxTeamNameRunes = 100
	maxTeamsPerUser  = 20 // teams one user may create
	maxTeamSize      = 50 // members + pending invitations
)

const (
	roleOwner  = "owner"
	roleMember = "member"
)

// cleanTeamName normalizes a team name; the second result is a user-facing
// message when it is unusable.
func cleanTeamName(raw string) (string, string) {
	name := collapseSpace(raw)
	switch n := utf8.RuneCountInString(name); {
	case n == 0:
		return "", "Please enter a team name."
	case n > maxTeamNameRunes:
		return "", fmt.Sprintf("Team names are at most %d characters.", maxTeamNameRunes)
	}
	return name, ""
}

// memberTeam resolves {id} to a team the CURRENT USER belongs to, else 404.
func (h *Handlers) memberTeam(w http.ResponseWriter, r *http.Request) (db.GetTeamForMemberRow, bool) {
	user := mustUser(r)
	id, ok := parseUUID(chiURLParam(r, "id"))
	if !ok {
		http.NotFound(w, r)
		return db.GetTeamForMemberRow{}, false
	}
	t, err := h.Queries.GetTeamForMember(r.Context(), db.GetTeamForMemberParams{TeamID: id, UserID: user.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r) // foreign OR missing
		return db.GetTeamForMemberRow{}, false
	}
	if err != nil {
		h.serverError(w, r, err)
		return db.GetTeamForMemberRow{}, false
	}
	return t, true
}

// ownerTeam is memberTeam plus "and you are its owner", else 403.
func (h *Handlers) ownerTeam(w http.ResponseWriter, r *http.Request) (db.GetTeamForMemberRow, bool) {
	t, ok := h.memberTeam(w, r)
	if !ok {
		return t, false
	}
	if t.Role != roleOwner {
		http.Error(w, "Only the team owner can do that.", http.StatusForbidden)
		return t, false
	}
	return t, true
}

// TeamsPage (GET /teams) lists the user's teams.
func (h *Handlers) TeamsPage(w http.ResponseWriter, r *http.Request) {
	h.renderTeams(w, r, "", http.StatusOK)
}

func (h *Handlers) renderTeams(w http.ResponseWriter, r *http.Request, errMsg string, status int) {
	user := mustUser(r)
	rows, err := h.Queries.ListTeamsForUser(r.Context(), user.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	teams := make([]web.TeamRowView, 0, len(rows))
	for _, t := range rows {
		teams = append(teams, web.TeamRowView{
			ID: uuidString(t.ID), Name: t.Name, Role: t.Role,
			MemberCount: int(t.MemberCount), IsOwner: t.Role == roleOwner,
		})
	}
	render(w, r, status, web.TeamsPage(h.nav(r), teams, errMsg))
}

// CreateTeam (POST /teams): the team and its owner membership are created in
// one transaction, so a team can never exist without an owner.
func (h *Handlers) CreateTeam(w http.ResponseWriter, r *http.Request) {
	user := mustUser(r)
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	name, msg := cleanTeamName(r.PostFormValue("name"))
	if msg != "" {
		h.renderTeams(w, r, msg, http.StatusUnprocessableEntity)
		return
	}
	ctx := r.Context()
	owned, err := h.Queries.CountTeamsOwnedBy(ctx, user.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if owned >= maxTeamsPerUser {
		h.renderTeams(w, r, fmt.Sprintf("You can create at most %d teams.", maxTeamsPerUser), http.StatusUnprocessableEntity)
		return
	}

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)
	team, err := q.CreateTeam(ctx, db.CreateTeamParams{Name: name, CreatedBy: user.ID})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := q.AddTeamMember(ctx, db.AddTeamMemberParams{TeamID: team.ID, UserID: user.ID, Role: roleOwner}); err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}
	h.Log.Info("team created", "team", uuidString(team.ID), "owner", user.Email)
	http.Redirect(w, r, "/teams/"+uuidString(team.ID), http.StatusSeeOther)
}

// TeamDetail (GET /teams/{id}).
func (h *Handlers) TeamDetail(w http.ResponseWriter, r *http.Request) {
	t, ok := h.memberTeam(w, r)
	if !ok {
		return
	}
	h.renderTeam(w, r, t, "", "", http.StatusOK)
}

func (h *Handlers) renderTeam(w http.ResponseWriter, r *http.Request, t db.GetTeamForMemberRow, errMsg, notice string, status int) {
	ctx := r.Context()
	user := mustUser(r)
	isOwner := t.Role == roleOwner

	members, err := h.Queries.ListTeamMembers(ctx, t.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	docs, err := h.Queries.ListDocumentsByTeam(ctx, db.ListDocumentsByTeamParams{TeamID: t.ID, UserID: user.ID})
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	v := web.TeamView{ID: uuidString(t.ID), Name: t.Name, Role: t.Role, IsOwner: isOwner}
	for _, m := range members {
		v.Members = append(v.Members, web.MemberView{
			UserID: uuidString(m.UserID), Email: m.Email, Role: m.Role,
			JoinedAt: m.JoinedAt.Time.UTC().Format(timeLayout),
			IsOwner:  m.Role == roleOwner,
			IsYou:    m.UserID == user.ID,
			// Only the owner removes people, and never the owner row.
			CanRemove: isOwner && m.Role == roleMember,
		})
	}
	if isOwner { // pending invitations are the owner's business only
		invites, err := h.Queries.ListPendingTeamInvites(ctx, t.ID)
		if err != nil {
			h.serverError(w, r, err)
			return
		}
		for _, i := range invites {
			v.Invites = append(v.Invites, web.PendingInviteView{
				ID: uuidString(i.ID), Email: i.Email,
				ExpiresAt: i.ExpiresAt.Time.UTC().Format(timeLayout),
			})
		}
	}
	for _, d := range docs {
		v.Docs = append(v.Docs, web.TeamDocView{
			ID: uuidString(d.Document.ID), Filename: d.Document.Filename,
			SizeHuman: humanizeBytes(d.Document.Size), Status: d.Document.Status,
			OwnerEmail: d.OwnerEmail, CreatedAt: d.Document.CreatedAt.Time.UTC().Format(timeLayout),
		})
	}
	render(w, r, status, web.TeamDetail(h.nav(r), v, errMsg, notice))
}

// InviteTeamMember (POST /teams/{id}/invite): owner only.
func (h *Handlers) InviteTeamMember(w http.ResponseWriter, r *http.Request) {
	t, ok := h.ownerTeam(w, r)
	if !ok {
		return
	}
	user := mustUser(r)
	ctx := r.Context()

	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	addr := normalizeEmail(r.PostFormValue("email"))
	if !validEmail(addr) {
		h.renderTeam(w, r, t, "Enter a valid email address.", "", http.StatusUnprocessableEntity)
		return
	}
	already, err := h.Queries.IsEmailTeamMember(ctx, db.IsEmailTeamMemberParams{TeamID: t.ID, Email: addr})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if already {
		h.renderTeam(w, r, t, addr+" is already a member of this team.", "", http.StatusUnprocessableEntity)
		return
	}
	members, err := h.Queries.CountTeamMembers(ctx, t.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	pending, err := h.Queries.CountPendingTeamInvites(ctx, t.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if members+pending >= maxTeamSize {
		h.renderTeam(w, r, t, fmt.Sprintf("A team can have at most %d members including pending invitations.", maxTeamSize), "", http.StatusUnprocessableEntity)
		return
	}

	raw, hash, err := auth.GenerateToken()
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)
	// Re-inviting replaces the previous pending invite: new token, new expiry.
	if err := q.DeletePendingTeamInvite(ctx, db.DeletePendingTeamInviteParams{TeamID: t.ID, Email: addr}); err != nil {
		h.serverError(w, r, err)
		return
	}
	if _, err := q.CreateTeamInvite(ctx, db.CreateTeamInviteParams{
		TeamID: t.ID, Email: addr, TokenHash: hash, InvitedBy: user.ID,
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(teamInviteTTL).UTC(), Valid: true},
	}); err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}

	// After commit: a mail failure must never undo the invitation.
	if err := h.Mailer.Send(ctx, teamInviteMessage(addr, t.Name, user.Email, h.Cfg.BaseURL+"/teams/join/"+raw)); err != nil {
		h.Log.Error("send team invite", "team", uuidString(t.ID), "to", addr, "err", err)
	}
	h.Log.Info("team invitation sent", "team", uuidString(t.ID), "to", addr)
	h.renderTeam(w, r, t, "", "Invitation sent to "+addr+".", http.StatusOK)
}

func teamInviteMessage(to, team, inviter, link string) email.Message {
	return email.Message{
		To:      to,
		Subject: fmt.Sprintf("%s invited you to the team %q on SignFlow", inviter, team),
		Text: fmt.Sprintf("%s invited you to join the team %q on SignFlow.\n\n"+
			"Open this link (valid 7 days) while signed in as %s:\n%s\n", inviter, team, to, link),
		HTML: fmt.Sprintf("<p>%s invited you to join the team <strong>%s</strong> on SignFlow.</p>"+
			"<p><a href=\"%s\">Accept the invitation</a> (valid 7 days) while signed in as %s.</p>",
			html.EscapeString(inviter), html.EscapeString(team), html.EscapeString(link), html.EscapeString(to)),
	}
}

// RevokeTeamInvite (POST /teams/{id}/invites/{inviteID}/revoke): owner only.
func (h *Handlers) RevokeTeamInvite(w http.ResponseWriter, r *http.Request) {
	t, ok := h.ownerTeam(w, r)
	if !ok {
		return
	}
	inviteID, ok := parseUUID(chiURLParam(r, "inviteID"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	// team_id is part of the WHERE, so an invite of another team can't be revoked here.
	n, err := h.Queries.RevokeTeamInvite(r.Context(), db.RevokeTeamInviteParams{ID: inviteID, TeamID: t.ID})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/teams/"+uuidString(t.ID), http.StatusSeeOther)
}

// RemoveTeamMember (POST /teams/{id}/members/{userID}/remove): owner only.
func (h *Handlers) RemoveTeamMember(w http.ResponseWriter, r *http.Request) {
	t, ok := h.ownerTeam(w, r)
	if !ok {
		return
	}
	target, ok := parseUUID(chiURLParam(r, "userID"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	user := mustUser(r)
	targetUser, err := h.Queries.GetUserByID(r.Context(), target)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	n, err := h.dropMember(r.Context(), t, targetUser, user, msgUnsharedRemoved(t.Name, targetUser.Email))
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 { // not a member, or the owner row: the SQL guard refused
		h.renderTeam(w, r, t, "That person can't be removed.", "", http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, "/teams/"+uuidString(t.ID), http.StatusSeeOther)
}

// LeaveTeam (POST /teams/{id}/leave): members only; the owner must delete the team.
func (h *Handlers) LeaveTeam(w http.ResponseWriter, r *http.Request) {
	t, ok := h.memberTeam(w, r)
	if !ok {
		return
	}
	user := mustUser(r)
	if t.Role == roleOwner {
		h.renderTeam(w, r, t, "The owner can't leave the team. Delete the team instead.", "", http.StatusUnprocessableEntity)
		return
	}
	if _, err := h.dropMember(r.Context(), t, user, user, msgUnsharedLeft(t.Name, user.Email)); err != nil {
		h.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/teams", http.StatusSeeOther)
}

// dropMember removes `target` from the team and, in the SAME transaction, takes
// back the sharing THEY granted: documents they uploaded to this team go
// private again, each with an audit event written by `actor`.
func (h *Handlers) dropMember(ctx context.Context, t db.GetTeamForMemberRow, target, actor db.User, auditMsg string) (int64, error) {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)

	n, err := q.RemoveTeamMember(ctx, db.RemoveTeamMemberParams{TeamID: t.ID, UserID: target.ID})
	if err != nil || n == 0 {
		return 0, err
	}
	shared, err := q.UnshareMemberDocuments(ctx, db.UnshareMemberDocumentsParams{TeamID: t.ID, OwnerID: target.ID})
	if err != nil {
		return 0, err
	}
	for _, d := range shared {
		if err := h.audit(ctx, q, d.ID, evtUnshared, auditMsg, actorUser(actor)); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit(ctx)
}

// DeleteTeam (POST /teams/{id}/delete): owner only. Documents are NOT deleted:
// they fall back to private (ON DELETE SET NULL) and each gets an audit event.
func (h *Handlers) DeleteTeam(w http.ResponseWriter, r *http.Request) {
	t, ok := h.ownerTeam(w, r)
	if !ok {
		return
	}
	user := mustUser(r)
	ctx := r.Context()

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)

	docs, err := q.ListTeamDocumentIDs(ctx, t.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	n, err := q.DeleteTeam(ctx, db.DeleteTeamParams{TeamID: t.ID, UserID: user.ID})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 {
		http.Error(w, "Only the team owner can do that.", http.StatusForbidden)
		return
	}
	for _, d := range docs {
		if err := h.audit(ctx, q, d.ID, evtUnshared, msgTeamDeleted(t.Name), actorUser(user)); err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}
	h.Log.Info("team deleted", "team", uuidString(t.ID), "documents_unshared", len(docs))
	http.Redirect(w, r, "/teams", http.StatusSeeOther)
}

// ---- invitation acceptance -------------------------------------------------

// lookupInvite resolves the URL token. Unknown, revoked, accepted and expired
// invitations all render the same "can't be used" page, so a token holder
// learns nothing about why.
func (h *Handlers) lookupInvite(w http.ResponseWriter, r *http.Request) (db.GetTeamInviteByTokenRow, bool) {
	setSignerHeaders(w) // secret link: no caching, no Referer
	token := chiURLParam(r, "token")
	if token == "" || len(token) > maxTokenLen {
		render(w, r, http.StatusNotFound, web.JoinInvalid(h.nav(r)))
		return db.GetTeamInviteByTokenRow{}, false
	}
	inv, err := h.Queries.GetTeamInviteByToken(r.Context(), auth.HashToken(token))
	if errors.Is(err, pgx.ErrNoRows) {
		render(w, r, http.StatusNotFound, web.JoinInvalid(h.nav(r)))
		return inv, false
	}
	if err != nil {
		h.serverError(w, r, err)
		return inv, false
	}
	if inv.AcceptedAt != nil || !inv.ExpiresAt.Time.After(time.Now()) {
		render(w, r, http.StatusGone, web.JoinInvalid(h.nav(r)))
		return inv, false
	}
	return inv, true
}

// JoinPage (GET /teams/join/{token}) is public so a logged-out invitee is told
// what to do; it never changes anything.
func (h *Handlers) JoinPage(w http.ResponseWriter, r *http.Request) {
	inv, ok := h.lookupInvite(w, r)
	if !ok {
		return
	}
	j := web.JoinView{Token: chiURLParam(r, "token"), TeamName: inv.TeamName, InvitedEmail: inv.Email, State: "ready"}
	user, loggedIn := UserFrom(r.Context())
	switch {
	case !loggedIn:
		j.State = "login"
	case normalizeEmail(user.Email) != inv.Email:
		j.State, j.YourEmail = "mismatch", user.Email
	}
	status := http.StatusOK
	if j.State == "mismatch" {
		status = http.StatusForbidden
	}
	render(w, r, status, web.JoinInvite(h.nav(r), j))
}

// JoinAccept (POST /teams/join/{token}) needs a session. Two things must hold:
// the token (proves access to the mailbox) AND the signed-in account's email
// equals the invited address (a forwarded link is useless to someone else).
func (h *Handlers) JoinAccept(w http.ResponseWriter, r *http.Request) {
	inv, ok := h.lookupInvite(w, r)
	if !ok {
		return
	}
	user := mustUser(r)
	if normalizeEmail(user.Email) != inv.Email {
		http.Error(w, "This invitation was sent to a different email address.", http.StatusForbidden)
		return
	}
	ctx := r.Context()

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)

	// Single-use + expiry enforced in SQL; a lost race updates zero rows.
	n, err := q.AcceptTeamInvite(ctx, inv.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 {
		render(w, r, http.StatusGone, web.JoinInvalid(h.nav(r)))
		return
	}
	err = q.AddTeamMember(ctx, db.AddTeamMemberParams{TeamID: inv.TeamID, UserID: user.ID, Role: roleMember})
	if isUniqueViolation(err) { // already a member: nothing to do
		_ = tx.Rollback(context.Background())
		http.Redirect(w, r, "/teams/"+uuidString(inv.TeamID), http.StatusSeeOther)
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}
	h.Log.Info("team invitation accepted", "team", uuidString(inv.TeamID), "email", user.Email)
	http.Redirect(w, r, "/teams/"+uuidString(inv.TeamID), http.StatusSeeOther)
}

// ---- sharing a document ------------------------------------------------------

// ShareDocument (POST /documents/{id}/share) sets or clears the team a document
// is shared with. Only the UPLOADER may do it, and only with a team they belong
// to (both enforced again in SetDocumentTeam's SQL). An empty team_id un-shares.
func (h *Handlers) ShareDocument(w http.ResponseWriter, r *http.Request) {
	doc, ok := h.accessibleDocument(w, r)
	if !ok {
		return
	}
	user := mustUser(r)
	ctx := r.Context()
	if doc.OwnerID != user.ID {
		http.Error(w, "Only the uploader can change who a document is shared with.", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	var target pgtype.UUID // invalid (NULL) = make private
	var targetTeam db.GetTeamForMemberRow
	if raw := r.PostFormValue("team_id"); raw != "" {
		id, ok := parseUUID(raw)
		if !ok {
			h.renderDocumentDetail(w, r, doc, "Choose one of your teams.")
			return
		}
		t, err := h.Queries.GetTeamForMember(ctx, db.GetTeamForMemberParams{TeamID: id, UserID: user.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			h.renderDocumentDetail(w, r, doc, "You are not a member of that team.")
			return
		}
		if err != nil {
			h.serverError(w, r, err)
			return
		}
		target, targetTeam = id, t
	}
	if target == doc.TeamID { // nothing changes
		http.Redirect(w, r, "/documents/"+uuidString(doc.ID), http.StatusSeeOther)
		return
	}

	// Name of the team being left, for the audit sentence.
	oldName := "a team"
	if doc.TeamID.Valid {
		if old, err := h.Queries.GetTeamForMember(ctx, db.GetTeamForMemberParams{TeamID: doc.TeamID, UserID: user.ID}); err == nil {
			oldName = old.Name
		}
	}

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	defer tx.Rollback(context.Background())
	q := h.Queries.WithTx(tx)

	n, err := q.SetDocumentTeam(ctx, db.SetDocumentTeamParams{ID: doc.ID, OwnerID: user.ID, TeamID: target})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 {
		h.renderDocumentDetail(w, r, doc, "You can only share with a team you belong to.")
		return
	}
	// Moving between teams is two facts, so two events: leaving the old, joining the new.
	if doc.TeamID.Valid {
		if err := h.audit(ctx, q, doc.ID, evtUnshared, msgUnshared(oldName), actorUser(user)); err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	if target.Valid {
		if err := h.audit(ctx, q, doc.ID, evtShared, msgShared(targetTeam.Name), actorUser(user)); err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		h.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/documents/"+uuidString(doc.ID), http.StatusSeeOther)
}
