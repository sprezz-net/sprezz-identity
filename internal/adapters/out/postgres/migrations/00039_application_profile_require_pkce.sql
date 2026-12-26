-- +goose Up
-- +goose StatementBegin

-- PKCE (RFC 7636) ties an authorization code to the client that asked for it. A public client has no secret, so without
-- PKCE a code taken from the redirect can be redeemed by whoever took it. The profile says whether its clients must use
-- PKCE; the server refuses to save a public client with it off, and it is on by default for every profile created from
-- now on.
--
-- The profiles that exist now were created before PKCE was required. Switching it on for them would stop clients that
-- work today, so they keep the setting off and the server warns about each public client in that state, until an
-- administrator turns it on. The two profiles the server makes itself are the exception: the console is a public client
-- and already sends PKCE, so they have it on.
ALTER TABLE application_profiles
    ADD COLUMN require_pkce BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE application_profiles SET require_pkce = TRUE WHERE is_system;

ALTER TABLE application_profiles
    ALTER COLUMN require_pkce SET DEFAULT TRUE;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE application_profiles DROP COLUMN IF EXISTS require_pkce;

-- +goose StatementEnd
