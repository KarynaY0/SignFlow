-- +goose Up
-- +goose StatementBegin
-- A signer is NOT a user: no account, no password. The emailed link carries a
-- random token; only its SHA-256 hash is stored here.
CREATE TABLE signers (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id     UUID        NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    email           TEXT        NOT NULL,
    token_hash      TEXT        NOT NULL UNIQUE,      -- hash only, never the raw token
    status          TEXT        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'signed')),
    signed_name     TEXT,                              -- filled in by the signing lesson
    signed_at       TIMESTAMPTZ,                       -- filled in by the signing lesson
    signed_doc_hash TEXT,                              -- SHA-256 of the document AT SIGNING TIME
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (document_id, email)                        -- can't invite the same email twice
);
CREATE INDEX idx_signers_document_id ON signers(document_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE signers;
-- +goose StatementEnd
