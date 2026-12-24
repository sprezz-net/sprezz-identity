-- +goose Up
-- +goose StatementBegin

-- A rotation used to make the new key sign the moment it existed, while a client may hold a copy of the published key
-- set for ten minutes: for that long it saw tokens signed with a key it had never heard of. A rotation is now two steps.
-- The next key is created and published first (staged: it verifies, it does not sign), and it starts signing at
-- activates_at, which is later by the lead time. A key with activates_at set, that does not sign and was never demoted,
-- is staged.
ALTER TABLE tenant_signing_keys ADD COLUMN activates_at TIMESTAMPTZ;

-- created_at decides when the next keys are created (when the keys that sign have reached a given age). It was a
-- TIMESTAMP without a zone, filled by the database clock; it is a TIMESTAMPTZ now and the application sets it.
ALTER TABLE tenant_signing_keys ALTER COLUMN created_at TYPE TIMESTAMPTZ;

-- One staged key per algorithm and tenant. Every node runs the maintenance, and nodes that run it at the same moment
-- all try to stage the successors: the first one wins and the others find the keys of the first.
CREATE UNIQUE INDEX uq_signing_keys_staged_per_algorithm
    ON tenant_signing_keys (tenant_id, algorithm)
    WHERE activates_at IS NOT NULL AND NOT is_active_signing AND demoted_at IS NULL AND is_active_verification;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS uq_signing_keys_staged_per_algorithm;
ALTER TABLE tenant_signing_keys ALTER COLUMN created_at TYPE TIMESTAMP;
ALTER TABLE tenant_signing_keys DROP COLUMN IF EXISTS activates_at;

-- +goose StatementEnd
