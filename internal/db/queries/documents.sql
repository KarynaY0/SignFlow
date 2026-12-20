-- name: CreateDocument :one
INSERT INTO documents (owner_id, filename, content_type, size, file_hash, storage_key)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: ListDocumentsByOwner :many
SELECT * FROM documents WHERE owner_id = $1 ORDER BY created_at DESC;

-- name: GetDocumentForOwner :one
-- Owner-scoped read: nothing is returned for someone else's document.
SELECT * FROM documents WHERE id = $1 AND owner_id = $2;

-- name: DeleteDraftDocument :execrows
-- Deletes only if the caller owns it AND it is still a draft. Returns rows affected.
DELETE FROM documents WHERE id = $1 AND owner_id = $2 AND status = 'draft';

-- name: MarkDocumentSent :one
-- Owner-scoped AND draft-guarded; no row (pgx.ErrNoRows) if either fails.
UPDATE documents SET status = 'sent'
WHERE id = $1 AND owner_id = $2 AND status = 'draft'
RETURNING *;
