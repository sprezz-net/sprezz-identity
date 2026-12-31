-- +goose Up
-- +goose StatementBegin

-- The audit trail must outlive the tenant it is about, and must not stand in the way of deleting one. The foreign key
-- (which 00028 made cascade again, deleting the trail with the tenant) goes, and the tenant is named by its UUID and its
-- domain, which stay meaningful after the row of the tenant is gone. tenant_id stays, empty once the tenant is deleted,
-- for rows written before this migration.
ALTER TABLE audit_event_log DROP CONSTRAINT IF EXISTS audit_event_log_tenant_id_fkey;
ALTER TABLE audit_event_log ALTER COLUMN tenant_id DROP NOT NULL;

ALTER TABLE audit_event_log
    ADD COLUMN tenant_uuid UUID,
    ADD COLUMN tenant_domain VARCHAR(253) NOT NULL DEFAULT '',
    ADD COLUMN schema_version SMALLINT NOT NULL DEFAULT 1,
    ADD COLUMN outcome VARCHAR(16) NOT NULL DEFAULT 'success',
    ADD COLUMN severity VARCHAR(16) NOT NULL DEFAULT 'info',
    ADD COLUMN actor_kind VARCHAR(16) NOT NULL DEFAULT 'system',
    ADD COLUMN target_kind VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN target_id VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN ip TEXT NOT NULL DEFAULT '',
    ADD COLUMN user_agent VARCHAR(256) NOT NULL DEFAULT '',
    ADD COLUMN request_id VARCHAR(128) NOT NULL DEFAULT '',
    ADD COLUMN aal SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN ial SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN acr VARCHAR(256) NOT NULL DEFAULT '',
    ADD COLUMN reason VARCHAR(256) NOT NULL DEFAULT '',
    -- Reserved for a hash chain (each row hashing the one before it), which makes a deleted row detectable. Unused.
    ADD COLUMN prev_hash BYTEA,
    ADD COLUMN hash BYTEA;

UPDATE audit_event_log SET tenant_uuid = (SELECT tenant_uuid FROM tenants WHERE tenants.id = audit_event_log.tenant_id)
WHERE tenant_uuid IS NULL;
-- Rows of a tenant that is already gone cannot be attributed; they get the nil UUID instead of blocking the migration.
UPDATE audit_event_log SET tenant_uuid = '00000000-0000-0000-0000-000000000000' WHERE tenant_uuid IS NULL;
ALTER TABLE audit_event_log ALTER COLUMN tenant_uuid SET NOT NULL;

CREATE INDEX idx_audit_event_tenant_time ON audit_event_log (tenant_uuid, occurred_at DESC);
CREATE INDEX idx_audit_event_tenant_type_time ON audit_event_log (tenant_uuid, event_type, occurred_at DESC);
CREATE INDEX idx_audit_event_ip ON audit_event_log (ip) WHERE ip <> '';

-- Append-only. The application never updates or deletes a row. Retention is the one exception: it runs in a transaction
-- that sets sprezz.audit_purge to 'on', which is a deliberate act that shows in the statement log.
CREATE FUNCTION audit_event_log_append_only() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('sprezz.audit_purge', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_event_log is append-only: % is not permitted', TG_OP USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_event_log_append_only
    BEFORE UPDATE OR DELETE ON audit_event_log
    FOR EACH ROW EXECUTE FUNCTION audit_event_log_append_only();

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS audit_event_log_append_only ON audit_event_log;
DROP FUNCTION IF EXISTS audit_event_log_append_only();
DROP INDEX IF EXISTS idx_audit_event_ip;
DROP INDEX IF EXISTS idx_audit_event_tenant_type_time;
DROP INDEX IF EXISTS idx_audit_event_tenant_time;
ALTER TABLE audit_event_log
    DROP COLUMN hash, DROP COLUMN prev_hash, DROP COLUMN reason, DROP COLUMN acr, DROP COLUMN ial, DROP COLUMN aal,
    DROP COLUMN request_id, DROP COLUMN user_agent, DROP COLUMN ip, DROP COLUMN target_id, DROP COLUMN target_kind,
    DROP COLUMN actor_kind, DROP COLUMN severity, DROP COLUMN outcome, DROP COLUMN schema_version,
    DROP COLUMN tenant_domain, DROP COLUMN tenant_uuid;
-- Rows of deleted tenants have no tenant_id; they cannot go back under the foreign key.
DELETE FROM audit_event_log WHERE tenant_id IS NULL;
ALTER TABLE audit_event_log ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE audit_event_log
    ADD CONSTRAINT audit_event_log_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE;
-- +goose StatementEnd
