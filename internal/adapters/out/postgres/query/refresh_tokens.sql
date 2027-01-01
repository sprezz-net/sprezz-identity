-- name: SaveRefreshToken :exec
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
)
INSERT INTO refresh_tokens (
    token_id,
    tenant_id,
    client_id,
    subject,
    scopes,
    token_family_id,
    is_used,
    expires_at,
    identity_provider_id,
    identity_provider_alias,
    session_id,
    partition_alias,
    acr,
    amr,
    audiences,
    confirmation_jkt
)
SELECT
    @token_id,
    tenant.id,
    @client_id,
    @subject,
    @scopes,
    @token_family_id,
    @is_used,
    @expires_at::timestamptz,
    @identity_provider_id::uuid,
    @identity_provider_alias,
    @session_id,
    @partition_alias,
    @acr,
    @amr::text[],
    @audiences::text[],
    @confirmation_jkt
FROM tenant;

-- name: GetRefreshToken :one
SELECT
    rt.token_id,
    rt.client_id,
    rt.subject,
    rt.scopes,
    rt.token_family_id,
    rt.is_used,
    rt.expires_at,
    rt.created_at,
    rt.identity_provider_id,
    rt.identity_provider_alias,
    rt.session_id,
    rt.partition_alias,
    rt.acr,
    rt.amr,
    rt.audiences,
    rt.confirmation_jkt,
    t.tenant_uuid
FROM refresh_tokens rt
JOIN tenants t ON t.id = rt.tenant_id
WHERE rt.token_id = $1
LIMIT 1;

-- name: RevokeRefreshTokensOfProvider :exec
-- Deletes the refresh tokens a user got through one identity provider, the whole family of each.
DELETE FROM refresh_tokens
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND subject = @subject
  AND identity_provider_id = @identity_provider_id::uuid;

-- name: MarkRefreshTokenUsed :execrows
-- Marks a refresh token used, only while it is not: of two requests that present the same token at the same moment exactly
-- one updates the row, and the other is told it lost.
UPDATE refresh_tokens
SET is_used = TRUE
WHERE token_id = @token_id
  AND NOT is_used;

-- name: RevokeRefreshTokenFamily :exec
DELETE FROM refresh_tokens
WHERE token_family_id = @token_family_id;

-- name: PurgeRefreshTokensByTenant :exec
DELETE FROM refresh_tokens
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid);

-- name: RevokeRefreshTokensOfSubject :exec
-- Deletes every refresh token of a user, whatever provider it came through, the whole family of each.
DELETE FROM refresh_tokens
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND subject = @subject;

-- name: RevokeRefreshTokensOfProviderForAll :exec
-- Deletes every refresh token that was issued through one identity provider, whoever holds it, the whole family of each.
DELETE FROM refresh_tokens
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND identity_provider_id = @identity_provider_id::uuid;
