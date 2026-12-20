-- name: CreatePasswordReset :exec
INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3);

-- name: GetValidPasswordReset :one
-- The query itself enforces "fresh and unexpired": no Go-side date checks.
SELECT * FROM password_reset_tokens
WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now();

-- name: MarkPasswordResetUsed :execrows
-- Single-use: only a still-fresh token can be spent (0 rows = lost a race).
UPDATE password_reset_tokens SET used_at = now() WHERE id = $1 AND used_at IS NULL;

-- name: InvalidateUserPasswordResets :exec
UPDATE password_reset_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL;
