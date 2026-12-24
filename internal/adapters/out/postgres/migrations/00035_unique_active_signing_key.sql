-- +goose Up
-- +goose StatementBegin

-- A tenant signs with exactly one key per algorithm: the keyring picks the active key of an algorithm by that
-- algorithm alone, and a second active key would leave nodes of a cluster signing with different keys. Nothing
-- enforced that so far, so two nodes starting together could each create the keys of a fresh tenant and both succeed.
--
-- Where that already happened, keep the newest active key of each algorithm as the signing key and demote the others
-- to verification-only. Nothing is deleted, so every token they signed keeps verifying.
UPDATE tenant_signing_keys k
SET is_active_signing = FALSE
WHERE k.is_active_signing
  AND EXISTS (
      SELECT 1
      FROM tenant_signing_keys newer
      WHERE newer.tenant_id = k.tenant_id
        AND newer.algorithm = k.algorithm
        AND newer.is_active_signing
        AND (newer.created_at, newer.id) > (k.created_at, k.id)
  );

CREATE UNIQUE INDEX uq_signing_keys_active_per_algorithm
    ON tenant_signing_keys (tenant_id, algorithm)
    WHERE is_active_signing;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS uq_signing_keys_active_per_algorithm;

-- +goose StatementEnd
