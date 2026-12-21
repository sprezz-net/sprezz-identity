-- +goose Up
-- +goose StatementBegin

-- Signing out of the console has to end the session at the admin tenant it signed in through. Otherwise that tenant
-- signs the browser straight back in (silent SSO) and the user stays signed in after clicking sign out. New tenants
-- get the setting when they are created; this switches it on for the admin-sso provider of existing ones and fills in
-- the end-session endpoint, which is the /oauth/logout of the host its discovery document is served from.
UPDATE identity_providers
SET config = config
    || jsonb_build_object('slo_enabled', TRUE)
    || CASE
         WHEN COALESCE(config->>'end_session_endpoint', '') = '' AND COALESCE(config->>'discovery_endpoint', '') <> ''
         THEN jsonb_build_object(
                'end_session_endpoint',
                regexp_replace(config->>'discovery_endpoint', '/\.well-known/openid-configuration$', '') || '/oauth/logout')
         ELSE '{}'::jsonb
       END
WHERE alias_name = 'admin-sso' AND idp_type = 'oidc';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- The values written above cannot be told apart from ones an operator set afterwards, so a rollback leaves them.
SELECT 1;

-- +goose StatementEnd
