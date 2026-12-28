-- name: GetApplicationByClientID :one
-- GetApplicationByClientID resolves an application, its profile, and its group (including permitted IDP UUIDs) in a single database roundtrip.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    a.id AS app_id,
    a.tenant_id,
    a.client_id,
    a.client_secret_hash,
    a.application_name,
    a.is_enabled AS app_enabled,
    a.is_system AS app_system,
    a.is_dynamic,
    a.created_at AS app_created_at,
    a.updated_at AS app_updated_at,
    a.last_used_at,
    p.id AS profile_id,
    p.profile_name,
    p.is_enabled AS profile_enabled,
    p.is_system AS profile_system,
    p.token_endpoint_auth_method,
    p.grant_types,
    p.response_types,
    p.access_token_lifetime,
    p.refresh_token_lifetime,
    p.id_token_lifetime,
    p.enforce_rtr,
    p.require_pkce,
    p.signing_algorithm,
    p.updated_at AS profile_updated_at,
    g.id AS group_id,
    g.group_name,
    g.is_enabled AS group_enabled,
    g.is_system AS group_system,
    g.redirect_uri,
    g.redirect_uris,
    g.post_logout_redirect_uris,
    g.front_channel_logout_uri,
    g.back_channel_logout_uri,
    g.allowed_scopes,
    g.default_scopes,
    g.allowed_audiences,
    g.default_idp_id, -- Cleaned name pointing to the type-safe column link
    g.updated_at AS group_updated_at,
    -- Aggregate allowed provider UUIDs directly into a type-safe Go array slice
    COALESCE(
        (SELECT ARRAY_AGG(agi.idp_id)
         FROM application_group_idps agi
         WHERE agi.group_id = g.id),
        '{}'::uuid[]
    )::uuid[] AS allowed_idp_ids
FROM applications a
JOIN tenant ON a.tenant_id = tenant.id
JOIN application_profiles p ON a.profile_id = p.id AND a.tenant_id = p.tenant_id
JOIN application_groups g ON a.group_id = g.id AND a.tenant_id = g.tenant_id
WHERE a.client_id = @client_id
LIMIT 1;

-- name: RegisterApplication :one
-- RegisterApplication inserts a new client registration mapping tightly bound to a multi-tenant isolation anchor.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
INSERT INTO applications (
    id,
    tenant_id,
    profile_id,
    group_id,
    application_name,
    client_id,
    client_secret_hash,
    is_dynamic,
    is_enabled,
    created_at,
    updated_at,
    last_used_at
)
SELECT
    @id::uuid,
    tenant.id,
    @profile_id::uuid,
    @group_id::uuid,
    @application_name,
    @client_id,
    @client_secret_hash,
    @is_dynamic,
    @is_enabled,
    @created_at::timestamptz,
    @updated_at::timestamptz,
    @last_used_at::timestamptz
FROM tenant
RETURNING id;

-- name: UpdateApplication :execrows
-- UpdateApplication modifies top-level client structural profile definitions. The secret hash is written too: this is
-- how a secret is rotated, so a caller that does not rotate it passes back the hash it read.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
UPDATE applications a
SET
    application_name = @application_name,
    is_enabled = @is_enabled,
    client_secret_hash = @client_secret_hash,
    profile_id = @profile_id::uuid,
    group_id = @group_id::uuid
FROM tenant
WHERE a.client_id = @client_id
  AND a.tenant_id = tenant.id;

-- name: GetProfileByName :one
-- GetProfileByName evaluates targeted token lifecycle thresholds assigned to an execution layout.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT ap.id, ap.tenant_id, ap.profile_name, ap.is_enabled, ap.is_system, ap.token_endpoint_auth_method, ap.grant_types, ap.response_types, ap.access_token_lifetime, ap.refresh_token_lifetime, ap.id_token_lifetime, ap.enforce_rtr, ap.require_pkce, ap.signing_algorithm, ap.created_at, ap.updated_at
FROM application_profiles ap, tenant
WHERE ap.profile_name = @profile_name AND ap.tenant_id = tenant.id
LIMIT 1;

-- name: GetGroupByName :one
-- GetGroupByName pulls basic routing whitelists and aggregates permission parameters matching clean variable names.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    g.id,
    g.tenant_id,
    g.group_name,
    g.is_enabled,
    g.is_system,
    g.redirect_uri,
    g.redirect_uris,
    g.post_logout_redirect_uris,
    g.front_channel_logout_uri,
    g.back_channel_logout_uri,
    g.allowed_scopes,
    g.default_scopes,
    g.allowed_audiences,
    g.default_idp_id,
    g.created_at,
    g.updated_at,
    COALESCE(
        (SELECT ARRAY_AGG(agi.idp_id)
         FROM application_group_idps agi
         WHERE agi.group_id = g.id),
        '{}'::uuid[]
    )::uuid[] AS allowed_idp_ids
FROM application_groups g, tenant
WHERE g.group_name = @group_name AND g.tenant_id = tenant.id
LIMIT 1;

-- name: GetApplicationsLogoutContextByTenant :many
-- GetApplicationsLogoutContextByTenant pulls lightweight registration metrics required to drive clean back-channel single sign-out trees.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    a.id,
    a.client_id,
    g.front_channel_logout_uri,
    g.back_channel_logout_uri,
    p.signing_algorithm
FROM applications a
JOIN tenant ON a.tenant_id = tenant.id
JOIN application_groups g ON a.group_id = g.id AND a.tenant_id = g.tenant_id
JOIN application_profiles p ON a.profile_id = p.id AND a.tenant_id = p.tenant_id
WHERE a.is_enabled = TRUE
  AND g.is_enabled = TRUE
  AND p.is_enabled = TRUE;

-- name: CreateApplicationProfile :exec
-- CreateApplicationProfile handles initial initialization parameters for structural lifetimes.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
INSERT INTO application_profiles (
    id,
    tenant_id,
    profile_name,
    is_enabled,
    is_system,
    token_endpoint_auth_method,
    grant_types,
    response_types,
    access_token_lifetime,
    id_token_lifetime,
    refresh_token_lifetime,
    enforce_rtr,
    require_pkce,
    signing_algorithm
)
SELECT
    @id::uuid,
    tenant.id,
    @profile_name,
    @is_enabled,
    @is_system,
    @token_endpoint_auth_method,
    @grant_types,
    @response_types,
    (@access_token_lifetime::integer || ' seconds')::interval,
    (@id_token_lifetime::integer || ' seconds')::interval,
    (@refresh_token_lifetime::integer || ' seconds')::interval,
    @enforce_rtr,
    @require_pkce,
    @signing_algorithm
FROM tenant;

-- name: CreateApplicationGroup :exec
-- CreateApplicationGroup records base attributes into your group table using the updated relational column suffix.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
INSERT INTO application_groups (
    id,
    tenant_id,
    group_name,
    is_enabled,
    is_system,
    allowed_scopes,
    default_scopes,
    allowed_audiences,
    default_idp_id, -- Cleaned name matching normalization schema updates
    redirect_uri,
    redirect_uris,
    post_logout_redirect_uris,
    front_channel_logout_uri,
    back_channel_logout_uri
)
SELECT
    @id::uuid,
    tenant.id,
    @group_name,
    @is_enabled,
    @is_system,
    @allowed_scopes,
    @default_scopes,
    @allowed_audiences,
    @default_idp_id::uuid, -- Type-safe UUID input parameter mapping
    @redirect_uri,
    @redirect_uris,
    @post_logout_redirect_uris,
    @front_channel_logout_uri,
    @back_channel_logout_uri
FROM tenant;

-- name: CreateApplication :exec
-- CreateApplication establishes core relational boundaries coupling structural definitions.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
INSERT INTO applications (
    id,
    tenant_id,
    profile_id,
    group_id,
    client_id,
    client_secret_hash,
    application_name,
    is_enabled,
    is_system
)
SELECT
    @id::uuid,
    tenant.id,
    @profile_id::uuid,
    @group_id::uuid,
    @client_id,
    @client_secret_hash,
    @application_name,
    @is_enabled,
    @is_system
FROM tenant;

-- name: DeleteApplication :execrows
-- DeleteApplication executes hard deletions on individual application profiles.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
DELETE FROM applications
WHERE client_id = @client_id
  AND tenant_id = (SELECT id FROM tenant);

-- name: UpdateApplicationProfile :execrows
-- UpdateApplicationProfile modifies token lifecycle parameters and cryptographic signature constraints.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
UPDATE application_profiles p
SET
    profile_name = @profile_name,
    is_enabled = @is_enabled,
    token_endpoint_auth_method = @token_endpoint_auth_method,
    grant_types = @grant_types,
    response_types = @response_types,
    access_token_lifetime = (@access_token_lifetime::integer || ' seconds')::interval,
    refresh_token_lifetime = (@refresh_token_lifetime::integer || ' seconds')::interval,
    id_token_lifetime = (@id_token_lifetime::integer || ' seconds')::interval,
    enforce_rtr = @enforce_rtr,
    require_pkce = @require_pkce,
    signing_algorithm = @signing_algorithm,
    updated_at = NOW()
FROM tenant
WHERE p.id = @id::uuid
  AND p.tenant_id = tenant.id;

-- name: UpdateApplicationGroup :execrows
-- UpdateApplicationGroup modifies top-level group boundaries and whitelist configurations.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
UPDATE application_groups g
SET
    group_name = @group_name,
    is_enabled = @is_enabled,
    allowed_scopes = @allowed_scopes,
    default_scopes = @default_scopes,
    allowed_audiences = @allowed_audiences,
    default_idp_id = @default_idp_id::uuid,
    redirect_uri = @redirect_uri,
    redirect_uris = @redirect_uris,
    post_logout_redirect_uris = @post_logout_redirect_uris,
    front_channel_logout_uri = @front_channel_logout_uri,
    back_channel_logout_uri = @back_channel_logout_uri,
    updated_at = NOW()
FROM tenant
WHERE g.id = @id::uuid
  AND g.tenant_id = tenant.id;

-- name: BindIdentityProvidersToGroup :copyfrom
-- BindIdentityProvidersToGroup handles bulk binary COPY streaming directly into your normalized permissions join table [O(1) insertion loop optimization].
INSERT INTO application_group_idps (group_id, idp_id, tenant_id)
VALUES ($1, $2, $3);

-- name: ClearIdentityProvidersFromGroup :exec
-- ClearIdentityProvidersFromGroup drops permission relations before rewriting values during updates.
DELETE FROM application_group_idps
WHERE group_id = @group_id::uuid AND tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid LIMIT 1);

-- name: GetApplicationsByGroup :many
-- GetApplicationsByGroup lists the applications bound to one authorization group (usage view and delete guard).
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    a.id,
    a.client_id,
    a.application_name,
    a.is_enabled,
    a.is_dynamic,
    a.created_at,
    a.updated_at,
    a.last_used_at,
    p.id AS profile_id,
    p.profile_name,
    g.id AS group_id,
    g.group_name
FROM applications a
JOIN tenant ON a.tenant_id = tenant.id
JOIN application_profiles p ON a.profile_id = p.id AND a.tenant_id = p.tenant_id
JOIN application_groups g ON a.group_id = g.id AND a.tenant_id = g.tenant_id
WHERE a.group_id = @group_id::uuid
ORDER BY a.application_name ASC;

-- name: GetApplicationsByProfile :many
-- GetApplicationsByProfile lists the applications bound to one security profile (usage view and delete guard).
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    a.id,
    a.client_id,
    a.application_name,
    a.is_enabled,
    a.is_dynamic,
    a.created_at,
    a.updated_at,
    a.last_used_at,
    p.id AS profile_id,
    p.profile_name,
    g.id AS group_id,
    g.group_name
FROM applications a
JOIN tenant ON a.tenant_id = tenant.id
JOIN application_profiles p ON a.profile_id = p.id AND a.tenant_id = p.tenant_id
JOIN application_groups g ON a.group_id = g.id AND a.tenant_id = g.tenant_id
WHERE a.profile_id = @profile_id::uuid
ORDER BY a.application_name ASC;

-- name: DeleteApplicationGroup :execrows
-- DeleteApplicationGroup removes a non-system group. Its identity provider bindings cascade.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
DELETE FROM application_groups g
USING tenant
WHERE g.id = @id::uuid
  AND g.tenant_id = tenant.id
  AND g.is_system = FALSE;

-- name: DeleteApplicationsOfGroupByName :exec
-- DeleteApplicationsOfGroupByName removes every application bound to the named group of a tenant.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
DELETE FROM applications a
USING application_groups g, tenant
WHERE g.group_name = @group_name
  AND g.tenant_id = tenant.id
  AND a.group_id = g.id
  AND a.tenant_id = tenant.id;

-- name: DeleteApplicationGroupByName :exec
-- DeleteApplicationGroupByName removes the named group of a tenant whatever its system flag. Its identity provider
-- bindings cascade; applications must be removed first.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
DELETE FROM application_groups g
USING tenant
WHERE g.group_name = @group_name
  AND g.tenant_id = tenant.id;

-- name: DeleteApplicationProfile :execrows
-- DeleteApplicationProfile removes a non-system profile.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
DELETE FROM application_profiles p
USING tenant
WHERE p.id = @id::uuid
  AND p.tenant_id = tenant.id
  AND p.is_system = FALSE;
