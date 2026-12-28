-- +goose Up
-- +goose StatementBegin

-- A provider lives in a partition of its own tenant. The key that said so was only partition_id -> partitions(id), so a
-- provider of one tenant could be put in the partition of another: it then showed up in that tenant's sign-in choices.
-- The pair (tenant_id, partition_id) now has to be a partition of that tenant. It needs the unique pair on partitions
-- (uq_partitions_tenant_id, migration 00024), which this migration relies on.

-- Fail with a clear message, not a bare constraint violation, when existing data already breaks the rule.
DO $$
DECLARE
    stray RECORD;
BEGIN
    SELECT t.domain_name, ip.alias_name INTO stray
    FROM identity_providers ip
    JOIN tenants t ON t.id = ip.tenant_id
    WHERE NOT EXISTS (
        SELECT 1 FROM partitions p WHERE p.id = ip.partition_id AND p.tenant_id = ip.tenant_id
    )
    LIMIT 1;

    IF FOUND THEN
        RAISE EXCEPTION 'the identity provider % of tenant % is in a partition of another tenant; move or delete it before upgrading',
            stray.alias_name, stray.domain_name;
    END IF;
END $$;

-- The composite key goes in first, so that the partition is never left without a key; the single-column one is dropped
-- after it, since the pair implies it (and cascades the same way).
ALTER TABLE identity_providers
    ADD CONSTRAINT fk_identity_providers_tenant_partition
    FOREIGN KEY (tenant_id, partition_id) REFERENCES partitions (tenant_id, id) ON DELETE CASCADE;

ALTER TABLE identity_providers DROP CONSTRAINT fk_identity_providers_partition;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE identity_providers
    ADD CONSTRAINT fk_identity_providers_partition FOREIGN KEY (partition_id) REFERENCES partitions(id) ON DELETE CASCADE;

ALTER TABLE identity_providers DROP CONSTRAINT fk_identity_providers_tenant_partition;

-- +goose StatementEnd
