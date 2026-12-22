-- +goose Up
-- Teams (shared workspaces).
--
-- OWNERSHIP MODEL: a document is always OWNED by its uploader (documents.owner_id
-- is unchanged). A team only grants ACCESS, and only when the uploader shares the
-- document with it (documents.team_id). That keeps every owner-scoped rule that
-- already exists valid, and makes "leave the team" simple: your sharing ends.
-- +goose StatementBegin
CREATE TABLE teams (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    created_by UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE team_members (
    team_id   UUID        NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id   UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role      TEXT        NOT NULL CHECK (role IN ('owner', 'member')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX idx_team_members_user ON team_members (user_id);
-- Exactly one owner per team, enforced by the database, not by handler code.
CREATE UNIQUE INDEX idx_team_members_one_owner ON team_members (team_id) WHERE role = 'owner';

-- Invitations are tokened exactly like signer links: only the SHA-256 of the
-- token is stored; the raw token exists only in the emailed link. Email is
-- stored lowercase-normalized.
CREATE TABLE team_invites (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id     UUID        NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    email       TEXT        NOT NULL,
    token_hash  TEXT        NOT NULL UNIQUE,
    invited_by  UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- At most one PENDING invite per (team, email); accepted ones are history.
CREATE UNIQUE INDEX idx_team_invites_pending ON team_invites (team_id, email) WHERE accepted_at IS NULL;

-- NULL = personal document. Deleting a team does NOT delete documents: they
-- fall back to private (SET NULL).
ALTER TABLE documents ADD COLUMN team_id UUID REFERENCES teams(id) ON DELETE SET NULL;
CREATE INDEX idx_documents_team ON documents (team_id) WHERE team_id IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE documents DROP COLUMN team_id;
DROP TABLE team_invites;
DROP TABLE team_members;
DROP TABLE teams;
-- +goose StatementEnd
