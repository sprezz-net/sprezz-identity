-- +goose Up
-- +goose StatementBegin

-- A client ID names an application inside its tenant: every lookup of a client takes the tenant as well, and two tenants
-- are separate installations as far as their clients go. The table was created with the ID unique across all tenants,
-- so one tenant's choice of a client ID (a console client is called admin_ui in each) blocked every other tenant from it.
-- The per-tenant key goes in first, so that the ID is never left without a uniqueness rule; the global one is dropped
-- after it. Existing rows are already unique across all tenants, so the new key cannot fail.
ALTER TABLE applications
    ADD CONSTRAINT applications_tenant_id_client_id_key UNIQUE (tenant_id, client_id);

ALTER TABLE applications
    DROP CONSTRAINT applications_client_id_key;

-- The plain index of the pair is now the key's index.
DROP INDEX IF EXISTS idx_applications_tenant_client;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Fails when two tenants already use the same client ID; those have to be renamed first.
CREATE INDEX idx_applications_tenant_client ON applications USING btree (tenant_id, client_id);

ALTER TABLE applications
    ADD CONSTRAINT applications_client_id_key UNIQUE (client_id);

ALTER TABLE applications
    DROP CONSTRAINT applications_tenant_id_client_id_key;

-- +goose StatementEnd
