-- +goose Up
-- +goose StatementBegin

-- A refresh token is an opaque random string that points at this row, so the row has to hold everything a new access
-- token is built from. It held the subject, the scopes, the client, the provider and the session, but not what the
-- first access token carried besides: the partition (the pid claim), the assurance the user signed in with (acr, amr),
-- the audiences, and the key a token is bound to (cnf.jkt). The refresh grant read those from the old access token
-- instead, which a refresh request does not carry, and so it could never succeed.
--
-- Refresh tokens that exist now were issued by a server whose refresh grant never worked, so none of them has been
-- traded yet. They keep the empty defaults and are refused when presented (see the service): the user signs in again.
ALTER TABLE refresh_tokens
    ADD COLUMN partition_alias TEXT NOT NULL DEFAULT '',
    ADD COLUMN acr TEXT NOT NULL DEFAULT '',
    ADD COLUMN amr TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN audiences TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN confirmation_jkt TEXT NOT NULL DEFAULT '';

-- A token is looked up by its value (the primary key) and replaced when used. These two lookups are by family: the
-- family is deleted when a used token is presented again.
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens (token_family_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_refresh_tokens_family;
ALTER TABLE refresh_tokens
    DROP COLUMN IF EXISTS confirmation_jkt,
    DROP COLUMN IF EXISTS audiences,
    DROP COLUMN IF EXISTS amr,
    DROP COLUMN IF EXISTS acr,
    DROP COLUMN IF EXISTS partition_alias;

-- +goose StatementEnd
