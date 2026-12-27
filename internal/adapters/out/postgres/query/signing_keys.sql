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
    tsk.nonce,
    tsk.created_at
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
    tsk.is_active_signing,
    tsk.created_at,
    tsk.activates_at,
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
    is_active_verification,
    created_at,
    activates_at
)
SELECT
    t.id,
    @kid::varchar,
    @algorithm::varchar,
    @encrypted_private_key::bytea,
    @public_jwk_json::varchar,
    @nonce::bytea,
    @is_active_signing::boolean,
    @is_active_verification::boolean,
    COALESCE(sqlc.narg('created_at')::timestamptz, NOW()),
    sqlc.narg('activates_at')::timestamptz
FROM tenant t
RETURNING id;

-- name: GetTenantsDueForNextKeys :many
-- Lists the tenants whose newest signing key was created at or before the given moment and that have no staged keys yet:
-- the ones that need their successors created. A tenant without signing keys is not listed; its keys are created the
-- first time they are needed.
SELECT t.tenant_uuid
FROM tenants t
WHERE (SELECT max(k.created_at) FROM tenant_signing_keys k WHERE k.tenant_id = t.id AND k.is_active_signing) <= @active_before::timestamptz
  AND NOT EXISTS (
      SELECT 1 FROM tenant_signing_keys s
      WHERE s.tenant_id = t.id
        AND s.activates_at IS NOT NULL AND NOT s.is_active_signing AND s.demoted_at IS NULL AND s.is_active_verification
  )
ORDER BY t.id
LIMIT @batch::int;

-- name: DemoteSigningKeysWithDueSuccessor :exec
-- First half of an activation: the signing keys that have a staged successor of the same algorithm whose time has come
-- stop signing, dated now. They keep verifying until they are retired.
UPDATE tenant_signing_keys cur
SET
    is_active_signing = FALSE,
    demoted_at = @now::timestamptz
WHERE cur.is_active_signing
  AND EXISTS (
      SELECT 1 FROM tenant_signing_keys nxt
      WHERE nxt.tenant_id = cur.tenant_id
        AND nxt.algorithm = cur.algorithm
        AND nxt.activates_at IS NOT NULL AND NOT nxt.is_active_signing AND nxt.demoted_at IS NULL
        AND nxt.is_active_verification
        AND nxt.activates_at <= @now::timestamptz
  );

-- name: PromoteDueSigningKeys :execrows
-- Second half of an activation: the staged keys whose time has come start signing.
UPDATE tenant_signing_keys
SET is_active_signing = TRUE
WHERE activates_at IS NOT NULL
  AND NOT is_active_signing
  AND demoted_at IS NULL
  AND is_active_verification
  AND activates_at <= @now::timestamptz;

-- name: RetireSigningKeys :execrows
-- Retires the keys of every tenant that have been demoted since before the given moment: they stop verifying and leave
-- the published JWKS. A key that still signs is never retired, and a demoted key without a date is left alone.
UPDATE tenant_signing_keys
SET is_active_verification = FALSE
WHERE NOT is_active_signing
  AND is_active_verification
  AND demoted_at IS NOT NULL
  AND demoted_at <= @demoted_before::timestamptz;

-- name: ListSigningKeysForRekey :many
-- Lists every key row of a tenant with its encrypted private key: the keys that sign, the staged and the demoted ones, and
-- the retired ones that are still stored. A change of the data encryption key has to cover all of them.
SELECT
    tsk.kid,
    tsk.algorithm,
    tsk.encrypted_private_key,
    tsk.nonce
FROM tenant_signing_keys tsk
INNER JOIN tenants t ON t.id = tsk.tenant_id
WHERE t.tenant_uuid = @tenant_uuid::uuid
ORDER BY tsk.id;

-- name: ResealSigningKey :execrows
-- Stores the private key of a key row encrypted with another data encryption key.
UPDATE tenant_signing_keys
SET
    encrypted_private_key = @encrypted_private_key,
    nonce = @nonce
WHERE kid = @kid
  AND tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid);

-- name: DeleteStagedSigningKeys :execrows
-- Removes the staged keys of a tenant: published, not signing yet and never demoted.
DELETE FROM tenant_signing_keys
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND activates_at IS NOT NULL
  AND NOT is_active_signing
  AND demoted_at IS NULL
  AND is_active_verification;

-- name: RetireDemotedSigningKeysOfTenant :execrows
-- Stops the demoted keys of a tenant from verifying, whenever they were demoted. A key that signs, or is staged, is left
-- alone.
UPDATE tenant_signing_keys
SET is_active_verification = FALSE
WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = @tenant_uuid::uuid)
  AND NOT is_active_signing
  AND is_active_verification
  AND demoted_at IS NOT NULL;
