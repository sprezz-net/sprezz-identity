-- name: GetActiveSigningKey :one
-- Fetches the single asymmetric key currently active for signing new tokens.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    tsk.kid,
    tsk.algorithm,
    tsk.encrypted_private_key,
    tsk.public_jwk_json,
    tsk.nonce
FROM tenant_signing_keys tsk
INNER JOIN tenant t ON t.id = tsk.tenant_id
WHERE tsk.is_active_signing = TRUE
LIMIT 1;

-- name: GetActiveSigningKeys :many
-- Loads all private cryptographic keys currently required to sign stateless tokens.
-- Leverages a canonical CTE lookup to securely translate the public UUIDv4 perimeter anchor.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    tsk.kid,
    tsk.algorithm,
    tsk.encrypted_private_key,
    tsk.public_jwk_json,
    tsk.nonce
FROM tenant_signing_keys tsk
INNER JOIN tenant t ON t.id = tsk.tenant_id
WHERE tsk.is_active_signing = TRUE;

-- name: GetActiveVerificationKeys :many
-- Loads all keys valid for token validation (overlapping lifecycle).
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    tsk.kid,
    tsk.algorithm,
    tsk.public_jwk_json,
    tsk.demoted_at
FROM tenant_signing_keys tsk
INNER JOIN tenant t ON t.id = tsk.tenant_id
WHERE tsk.is_active_verification = TRUE
ORDER BY tsk.id DESC;

-- name: InsertSigningKey :one
-- Inserts a new keypair generated at storage level by native Postgres 18 uuidv7().
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
INSERT INTO tenant_signing_keys (
    tenant_id,
    kid,
    algorithm,
    encrypted_private_key,
    public_jwk_json,
    nonce,
    is_active_signing,
    is_active_verification
)
SELECT
    t.id,
    @kid::varchar,
    @algorithm::varchar,
    @encrypted_private_key::bytea,
    @public_jwk_json::varchar,
    @nonce::bytea,
    @is_active_signing::boolean,
    @is_active_verification::boolean
FROM tenant t
RETURNING id;

-- name: RotateSigningKeysTransaction :exec
-- Demotes the current active signing key to verification-only, and dates the demotion: the key is retired once it
-- has been demoted for longer than the retention. A new key must be inserted in the same database transaction.
WITH tenant AS (
    SELECT id
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
UPDATE tenant_signing_keys tsk
SET
    is_active_signing = FALSE,
    demoted_at = @demoted_at::timestamptz
FROM tenant t
WHERE tsk.tenant_id = t.id
  AND tsk.is_active_signing = TRUE;

-- name: RetireSigningKeys :execrows
-- Retires the keys of every tenant that have been demoted since before the given moment: they stop verifying and leave
-- the published JWKS. A key that still signs is never retired, and a demoted key without a date is left alone.
UPDATE tenant_signing_keys
SET is_active_verification = FALSE
WHERE NOT is_active_signing
  AND is_active_verification
  AND demoted_at IS NOT NULL
  AND demoted_at <= @demoted_before::timestamptz;
