-- +goose Up
-- Capstone: a signer may DECLINE. 'declined' is terminal for the signer and,
-- by the rule "one decline ends the whole request", for the document too.
--
-- A CHECK constraint cannot be altered in place, so each is dropped and
-- re-added. Migrations 00004/00005 declared them inline and unnamed, so
-- Postgres named them <table>_<column>_check; we reuse those names.
-- +goose StatementBegin
ALTER TABLE signers   ADD COLUMN decline_reason TEXT;

ALTER TABLE signers   DROP CONSTRAINT signers_status_check;
ALTER TABLE signers   ADD  CONSTRAINT signers_status_check
    CHECK (status IN ('pending', 'signed', 'declined'));

ALTER TABLE documents DROP CONSTRAINT documents_status_check;
ALTER TABLE documents ADD  CONSTRAINT documents_status_check
    CHECK (status IN ('draft', 'sent', 'completed', 'declined'));
-- +goose StatementEnd

-- +goose Down
-- Rows already in the new states would violate the restored constraints, so
-- map them back to the closest old state first. (Lossy by necessity: the
-- decline itself, and its reason, are dropped with the column. The audit
-- trail keeps the evidence.)
-- +goose StatementBegin
UPDATE signers   SET status = 'pending' WHERE status = 'declined';
UPDATE documents SET status = 'sent'    WHERE status = 'declined';

ALTER TABLE documents DROP CONSTRAINT documents_status_check;
ALTER TABLE documents ADD  CONSTRAINT documents_status_check
    CHECK (status IN ('draft', 'sent', 'completed'));

ALTER TABLE signers   DROP CONSTRAINT signers_status_check;
ALTER TABLE signers   ADD  CONSTRAINT signers_status_check
    CHECK (status IN ('pending', 'signed'));

ALTER TABLE signers   DROP COLUMN decline_reason;
-- +goose StatementEnd
