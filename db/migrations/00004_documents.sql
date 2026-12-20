-- +goose Up
-- +goose StatementBegin
CREATE TABLE documents (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    filename     TEXT        NOT NULL,
    content_type TEXT        NOT NULL,
    size         BIGINT      NOT NULL,
    file_hash    TEXT        NOT NULL,        -- SHA-256 hex of the uploaded bytes
    storage_key  TEXT        NOT NULL,        -- opaque key into the Store (NOT the row id)
    -- TEXT + CHECK rather than a Postgres ENUM: adding a state later is a
    -- cheap constraint change, not an ALTER TYPE.
    status       TEXT        NOT NULL DEFAULT 'draft'
                             CHECK (status IN ('draft', 'sent', 'completed')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_documents_owner_id ON documents(owner_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE documents;
-- +goose StatementEnd
