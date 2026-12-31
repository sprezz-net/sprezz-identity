-- +goose Up
-- +goose StatementBegin

-- The audit trail is partitioned so that retention is the dropping of whole partitions: by retention class (what an attacker
-- can repeat at will is kept for a shorter time) and then by month. Dropping a partition fires no row trigger and needs no
-- DELETE, so the table itself can refuse every UPDATE and DELETE, and the role of the server can be left without the right
-- to do either. Only the maintenance role (the owner) creates and drops partitions.
--
-- No events were stored when this migration was written, so the table is replaced and not converted. Rows that exist are
-- copied over as 'standard', the class that is kept longer, so a row is never kept shorter than it should be.

ALTER TABLE audit_event_log RENAME TO audit_event_log_unpartitioned;
DROP TRIGGER IF EXISTS audit_event_log_append_only ON audit_event_log_unpartitioned;
ALTER INDEX idx_audit_event_stream RENAME TO idx_audit_event_stream_old;
ALTER INDEX idx_audit_event_tenant_time RENAME TO idx_audit_event_tenant_time_old;
ALTER INDEX idx_audit_event_tenant_type_time RENAME TO idx_audit_event_tenant_type_time_old;
ALTER INDEX idx_audit_event_ip RENAME TO idx_audit_event_ip_old;

CREATE TABLE audit_event_log (
    event_id UUID NOT NULL DEFAULT gen_random_uuid(),
    -- The tenant is named by its UUID, which stays meaningful after the tenant is deleted; tenant_id is filled in while it
    -- exists. There is no foreign key: a deleted tenant neither deletes its trail nor is blocked by it.
    tenant_id INTEGER,
    tenant_uuid UUID NOT NULL,
    tenant_domain VARCHAR(253) NOT NULL DEFAULT '',
    schema_version SMALLINT NOT NULL DEFAULT 1,
    event_type VARCHAR(100) NOT NULL,
    retention_class VARCHAR(16) NOT NULL DEFAULT 'standard',
    outcome VARCHAR(16) NOT NULL DEFAULT 'success',
    severity VARCHAR(16) NOT NULL DEFAULT 'info',
    actor_kind VARCHAR(16) NOT NULL DEFAULT 'system',
    subject VARCHAR(255) NOT NULL,
    target_kind VARCHAR(64) NOT NULL DEFAULT '',
    target_id VARCHAR(255) NOT NULL DEFAULT '',
    client_id VARCHAR(255) NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    user_agent VARCHAR(256) NOT NULL DEFAULT '',
    request_id VARCHAR(128) NOT NULL DEFAULT '',
    aal SMALLINT NOT NULL DEFAULT 0,
    ial SMALLINT NOT NULL DEFAULT 0,
    acr VARCHAR(256) NOT NULL DEFAULT '',
    reason VARCHAR(256) NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}',
    -- Reserved for a hash chain (each row hashing the one before it), which makes a deleted row detectable. Unused.
    prev_hash BYTEA,
    hash BYTEA,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, retention_class, occurred_at),
    CONSTRAINT audit_event_log_class_check CHECK (retention_class IN ('standard', 'noisy'))
) PARTITION BY LIST (retention_class);

-- The indexes lead with the tenant, because the trail is read per tenant, and are made on every partition.
CREATE INDEX idx_audit_event_tenant_time ON audit_event_log (tenant_uuid, occurred_at DESC);
CREATE INDEX idx_audit_event_tenant_type_time ON audit_event_log (tenant_uuid, event_type, occurred_at DESC);
CREATE INDEX idx_audit_event_ip ON audit_event_log (ip) WHERE ip <> '';

-- The class partitions are partitioned by month themselves.
CREATE TABLE audit_event_log_standard PARTITION OF audit_event_log FOR VALUES IN ('standard') PARTITION BY RANGE (occurred_at);
CREATE TABLE audit_event_log_noisy PARTITION OF audit_event_log FOR VALUES IN ('noisy') PARTITION BY RANGE (occurred_at);

-- Creates the partition of one class for the month that holds the moment, when it is not there yet, and returns its name.
-- It is the only place the names of partitions are made.
CREATE FUNCTION audit_event_log_ensure_partition(class TEXT, moment TIMESTAMPTZ) RETURNS TEXT AS $$
DECLARE
    month_start TIMESTAMPTZ := date_trunc('month', moment AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
    month_end   TIMESTAMPTZ := month_start + INTERVAL '1 month';
    part_name   TEXT;
BEGIN
    IF class NOT IN ('standard', 'noisy') THEN
        RAISE EXCEPTION 'unknown audit retention class %', class;
    END IF;
    part_name := format('audit_event_log_%s_%s', class, to_char(month_start AT TIME ZONE 'UTC', 'YYYYMM'));
    EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
        part_name, 'audit_event_log_' || class, month_start, month_end);
    RETURN part_name;
END;
$$ LANGUAGE plpgsql;

-- The partitions of this month and the next three, for both classes, so that nothing waits for the first maintenance run.
SELECT audit_event_log_ensure_partition(c, NOW() + (n || ' month')::interval)
FROM unnest(ARRAY['standard', 'noisy']) AS c, generate_series(0, 3) AS n;

-- Rows of the old table (there should be none): into the partition of their month.
SELECT audit_event_log_ensure_partition('standard', m)
FROM (SELECT DISTINCT date_trunc('month', occurred_at) AS m FROM audit_event_log_unpartitioned) old;

INSERT INTO audit_event_log (event_id, tenant_id, tenant_uuid, tenant_domain, schema_version, event_type, retention_class,
    outcome, severity, actor_kind, subject, target_kind, target_id, client_id, ip, user_agent, request_id, aal, ial, acr,
    reason, payload, occurred_at)
SELECT event_id, tenant_id, tenant_uuid, tenant_domain, schema_version, event_type, 'standard',
    outcome, severity, actor_kind, subject, target_kind, target_id, client_id, ip, user_agent, request_id, aal, ial, acr,
    reason, payload, occurred_at
FROM audit_event_log_unpartitioned;

DROP TABLE audit_event_log_unpartitioned;

-- The table refuses every change of a row. There is no exception: retention drops partitions, which fires no row trigger.
CREATE OR REPLACE FUNCTION audit_event_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_event_log is append-only: % is not permitted', TG_OP USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_event_log_append_only
    BEFORE UPDATE OR DELETE ON audit_event_log
    FOR EACH ROW EXECUTE FUNCTION audit_event_log_append_only();

-- TRUNCATE is not a row operation, so it has a trigger of its own.
CREATE TRIGGER audit_event_log_no_truncate
    BEFORE TRUNCATE ON audit_event_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_event_log_append_only();

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Back to the single table of 00042, with its rows.
CREATE TABLE audit_event_log_flat (LIKE audit_event_log INCLUDING DEFAULTS);
INSERT INTO audit_event_log_flat SELECT * FROM audit_event_log;
DROP TABLE audit_event_log;
DROP FUNCTION IF EXISTS audit_event_log_ensure_partition(TEXT, TIMESTAMPTZ);
ALTER TABLE audit_event_log_flat DROP COLUMN retention_class;
ALTER TABLE audit_event_log_flat RENAME TO audit_event_log;
ALTER TABLE audit_event_log ADD PRIMARY KEY (event_id);
CREATE INDEX idx_audit_event_stream ON audit_event_log (tenant_id, subject, event_type);
CREATE INDEX idx_audit_event_tenant_time ON audit_event_log (tenant_uuid, occurred_at DESC);
CREATE INDEX idx_audit_event_tenant_type_time ON audit_event_log (tenant_uuid, event_type, occurred_at DESC);
CREATE INDEX idx_audit_event_ip ON audit_event_log (ip) WHERE ip <> '';
CREATE OR REPLACE FUNCTION audit_event_log_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_event_log is append-only: % is not permitted', TG_OP USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER audit_event_log_append_only
    BEFORE UPDATE OR DELETE ON audit_event_log
    FOR EACH ROW EXECUTE FUNCTION audit_event_log_append_only();
-- +goose StatementEnd
