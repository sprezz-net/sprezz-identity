-- name: SaveAuthSession :exec
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
INSERT INTO auth_sessions (
    code,
    tenant_id,
    client_id,
    subject,
    code_challenge,
    challenge_method,
    redirect_uri,
    scopes,
    expires_at,
    session_id,
    state,
    nonce,
    acr_values,
    identity_provider_id,
    identity_provider_alias
)
SELECT
    @code,
    tenant.id,
    @client_id,
    @subject,
    @code_challenge,
    @challenge_method,
    @redirect_uri,
    @scopes,
    @expires_at::timestamptz,
    @session_id,
    @state,
    @nonce,
    @acr_values,
    @identity_provider_id::uuid,
    @identity_provider_alias
FROM tenant;

-- name: ConsumeAuthSession :one
WITH deleted_session AS (
    DELETE FROM auth_sessions
    WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid LIMIT 1)
      AND code = @code
    RETURNING
        code,
        client_id,
        subject,
        code_challenge,
        challenge_method,
        redirect_uri,
        scopes,
        expires_at,
        session_id,
        state,
        nonce,
        acr_values,
        identity_provider_id,
        identity_provider_alias
)
SELECT
    ds.code,
    ds.client_id,
    ds.subject,
    ds.code_challenge,
    ds.challenge_method,
    ds.redirect_uri,
    ds.scopes,
    ds.expires_at,
    ds.session_id,
    ds.state,
    ds.nonce,
    ds.acr_values,
    ds.identity_provider_id,
    ds.identity_provider_alias
FROM deleted_session ds;

-- name: RevokeAuthSessionsOfProvider :exec
-- Deletes the authorization codes a user got through one identity provider.
DELETE FROM auth_sessions
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND subject = @subject
  AND identity_provider_id = @identity_provider_id::uuid;

-- name: PurgeAuthSessionsByTenant :exec
DELETE FROM auth_sessions
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid);

-- name: RevokeAuthSessionsOfSubject :exec
-- Deletes the authorization codes of a user that were not exchanged yet, whatever provider they came through.
DELETE FROM auth_sessions
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND subject = @subject;

-- name: RevokeAuthSessionsOfProviderForAll :exec
-- Deletes the authorization codes, not exchanged yet, that were issued through one identity provider, whoever holds them.
DELETE FROM auth_sessions
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND identity_provider_id = @identity_provider_id::uuid;
