-- +goose Up
-- +goose StatementBegin

-- A rotation demotes the key that signed until then: it stops signing but keeps verifying, so tokens it signed stay
-- valid. Nothing ever stopped it verifying, so every rotation added keys to the published JWKS for good.
--
-- demoted_at is when a key stopped signing. A key that has been demoted for longer than the configured retention
-- (key_retention) is retired: is_active_verification turns FALSE, it leaves the JWKS and no longer verifies.
ALTER TABLE tenant_signing_keys ADD COLUMN demoted_at TIMESTAMPTZ;

-- Keys demoted before this column existed have no date. They get the moment of this migration, so every one of them
-- gets a full retention period from now and no token is cut off by the upgrade.
UPDATE tenant_signing_keys SET demoted_at = NOW() WHERE NOT is_active_signing;

-- Retirement looks for demoted keys that still verify.
CREATE INDEX idx_signing_keys_retirement
    ON tenant_signing_keys (demoted_at)
    WHERE NOT is_active_signing AND is_active_verification;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_signing_keys_retirement;
ALTER TABLE tenant_signing_keys DROP COLUMN IF EXISTS demoted_at;

-- +goose StatementEnd
