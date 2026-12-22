-- name: CreateDocument :one
INSERT INTO documents (owner_id, filename, content_type, size, file_hash, storage_key)
VALUES ($1, $2, $3, $4, $5, $6)
    RETURNING *;

-- name: ListDocumentsForUser :many
-- Everything this user may see: documents they uploaded, plus documents that
-- were shared with a team they belong to. viewer_role is the user's role in the
-- document's team ('' for a personal document), used to decide who may delete.
SELECT sqlc.embed(d),
       t.name  AS team_name,
       u.email AS owner_email,
       COALESCE((SELECT m.role FROM team_members m
                 WHERE m.team_id = d.team_id AND m.user_id = sqlc.arg(user_id)), '')::text AS viewer_role
FROM documents d
         JOIN users u ON u.id = d.owner_id
         LEFT JOIN teams t ON t.id = d.team_id
WHERE d.owner_id = sqlc.arg(user_id)
   OR EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = d.team_id AND m.user_id = sqlc.arg(user_id))
ORDER BY d.created_at DESC;

-- name: ListDocumentsByTeam :many
-- Documents shared with one team. Membership is re-checked in SQL, so even a
-- handler bug cannot list a team's documents for a non-member.
SELECT sqlc.embed(d), u.email AS owner_email
FROM documents d
         JOIN users u ON u.id = d.owner_id
WHERE d.team_id = sqlc.arg(team_id)
  AND EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = d.team_id AND m.user_id = sqlc.arg(user_id))
ORDER BY d.created_at DESC;

-- name: GetDocumentForOwner :one
-- Owner-only read: nothing is returned for someone else's document.
SELECT * FROM documents WHERE id = $1 AND owner_id = $2;

-- name: GetDocumentForUser :one
-- THE access rule for every owner-facing {id} route: you uploaded it, OR it is
-- shared with a team you belong to. Anything else returns no row (404).
SELECT d.* FROM documents d
WHERE d.id = sqlc.arg(id)
  AND (d.owner_id = sqlc.arg(user_id)
    OR EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = d.team_id AND m.user_id = sqlc.arg(user_id)));

-- name: DeleteDraftDocument :execrows
-- Deletes only a DRAFT, and only by its uploader or by the owner of the team it
-- is shared with. Returns rows affected.
DELETE FROM documents d
WHERE d.id = sqlc.arg(id) AND d.status = 'draft'
  AND (d.owner_id = sqlc.arg(user_id)
    OR EXISTS (SELECT 1 FROM team_members m
               WHERE m.team_id = d.team_id AND m.user_id = sqlc.arg(user_id) AND m.role = 'owner'));

-- name: MarkDocumentSent :one
-- Access-scoped AND draft-guarded; no row (pgx.ErrNoRows) if either fails.
-- Any team member may send a shared draft for signature.
UPDATE documents d SET status = 'sent'
WHERE d.id = sqlc.arg(id) AND d.status = 'draft'
  AND (d.owner_id = sqlc.arg(user_id)
    OR EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = d.team_id AND m.user_id = sqlc.arg(user_id)))
    RETURNING d.*;

-- name: SetDocumentTeam :execrows
-- Only the uploader can share, and only with a team they belong to. A NULL
-- team_id un-shares. Zero rows = not your document or not your team.
UPDATE documents SET team_id = sqlc.narg(team_id)
WHERE id = sqlc.arg(id) AND owner_id = sqlc.arg(owner_id)
  AND (sqlc.narg(team_id)::uuid IS NULL
       OR EXISTS (SELECT 1 FROM team_members m
                   WHERE m.team_id = sqlc.narg(team_id)::uuid AND m.user_id = sqlc.arg(owner_id)));

-- name: ListTeamDocumentIDs :many
SELECT id, filename FROM documents WHERE team_id = $1;

-- name: UnshareMemberDocuments :many
-- When a member leaves or is removed, the documents THEY shared with the team
-- go private again. Returns what changed so each gets an audit event.
UPDATE documents SET team_id = NULL
WHERE team_id = $1 AND owner_id = $2
    RETURNING id, filename;

-- name: GetDocument :one
-- UNSCOPED by owner. ONLY for token-authorized flows (signer pages), where the
-- signer row — found by token — is what authorizes access to this document.
SELECT * FROM documents WHERE id = $1;

-- name: LockDocument :one
-- Row lock for the sign/decline transactions: serializes them per document, so
-- "document is still open" is checked and acted on atomically.
SELECT * FROM documents WHERE id = $1 FOR UPDATE;

-- name: MarkDocumentCompleted :execrows
UPDATE documents SET status = 'completed' WHERE id = $1 AND status = 'sent';

-- name: MarkDocumentDeclined :execrows
-- One decline ends the whole request. Guarded: only a 'sent' document can be declined.
UPDATE documents SET status = 'declined' WHERE id = $1 AND status = 'sent';
