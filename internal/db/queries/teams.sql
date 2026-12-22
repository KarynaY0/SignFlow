-- name: CreateTeam :one
INSERT INTO teams (name, created_by) VALUES ($1, $2) RETURNING *;

-- name: AddTeamMember :exec
INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, $3);

-- name: CountTeamsOwnedBy :one
SELECT count(*) FROM teams WHERE created_by = $1;

-- name: GetTeamForMember :one
-- Membership-scoped read: no row (ErrNoRows) for a non-member, so a foreign
-- team is indistinguishable from a missing one.
SELECT t.id, t.name, t.created_by, t.created_at, m.role
FROM teams t
JOIN team_members m ON m.team_id = t.id
WHERE t.id = sqlc.arg(team_id) AND m.user_id = sqlc.arg(user_id);

-- name: ListTeamsForUser :many
SELECT t.id, t.name, t.created_at, m.role,
       (SELECT count(*) FROM team_members x WHERE x.team_id = t.id) AS member_count
FROM teams t
JOIN team_members m ON m.team_id = t.id
WHERE m.user_id = $1
ORDER BY t.name;

-- name: ListTeamMembers :many
SELECT u.id AS user_id, u.email, m.role, m.joined_at
FROM team_members m
JOIN users u ON u.id = m.user_id
WHERE m.team_id = $1
ORDER BY (m.role = 'owner') DESC, u.email;

-- name: CountTeamMembers :one
SELECT count(*) FROM team_members WHERE team_id = $1;

-- name: RemoveTeamMember :execrows
-- The role guard lives in SQL: the owner row can never be removed this way.
DELETE FROM team_members WHERE team_id = $1 AND user_id = $2 AND role = 'member';

-- name: DeleteTeam :execrows
-- Only the team's owner can delete it. Zero rows = not allowed / not found.
DELETE FROM teams t
WHERE t.id = sqlc.arg(team_id)
  AND EXISTS (SELECT 1 FROM team_members m
              WHERE m.team_id = t.id AND m.user_id = sqlc.arg(user_id) AND m.role = 'owner');

-- name: IsEmailTeamMember :one
SELECT EXISTS (
    SELECT 1 FROM team_members m JOIN users u ON u.id = m.user_id
    WHERE m.team_id = $1 AND lower(u.email) = $2
);

-- name: DeletePendingTeamInvite :exec
-- Re-inviting replaces the old pending invite (fresh token, fresh expiry).
DELETE FROM team_invites WHERE team_id = $1 AND email = $2 AND accepted_at IS NULL;

-- name: CreateTeamInvite :one
INSERT INTO team_invites (team_id, email, token_hash, invited_by, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: ListPendingTeamInvites :many
SELECT * FROM team_invites WHERE team_id = $1 AND accepted_at IS NULL ORDER BY created_at;

-- name: CountPendingTeamInvites :one
SELECT count(*) FROM team_invites WHERE team_id = $1 AND accepted_at IS NULL;

-- name: RevokeTeamInvite :execrows
DELETE FROM team_invites WHERE id = $1 AND team_id = $2 AND accepted_at IS NULL;

-- name: GetTeamInviteByToken :one
SELECT i.*, t.name AS team_name
FROM team_invites i
JOIN teams t ON t.id = i.team_id
WHERE i.token_hash = $1;

-- name: AcceptTeamInvite :execrows
-- Single-use + expiry guard in SQL, same idea as signing: a spent or expired
-- invite updates zero rows.
UPDATE team_invites SET accepted_at = now()
WHERE id = $1 AND accepted_at IS NULL AND expires_at > now();
