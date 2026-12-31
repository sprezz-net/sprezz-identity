-- name: InsertAuditEvent :exec
-- InsertAuditEvent appends one event to the audit trail. The tenant is named by its UUID, which stays valid when the
-- tenant is deleted; the integer id is filled in while the tenant exists, and is null after.
INSERT INTO audit_event_log (
    event_id, tenant_id, tenant_uuid, tenant_domain, schema_version, event_type, retention_class, outcome, severity,
    actor_kind, subject, target_kind, target_id, client_id, ip, user_agent, request_id,
    aal, ial, acr, reason, payload, occurred_at
) VALUES (
    @event_id::uuid,
    (SELECT t.id FROM tenants t WHERE t.tenant_uuid = @tenant_uuid::uuid),
    @tenant_uuid::uuid, @tenant_domain::text, @schema_version::smallint, @event_type::text, @retention_class::text, @outcome::text, @severity::text,
    @actor_kind::text, @subject::text, @target_kind::text, @target_id::text, @client_id::text, @ip::text,
    @user_agent::text, @request_id::text, @aal::smallint, @ial::smallint, @acr::text, @reason::text,
    @payload::jsonb, @occurred_at::timestamptz
);

-- name: ListAuditEvents :many
-- ListAuditEvents reads the trail of ONE tenant, newest first. The tenant always comes from the signed-in session; there
-- is no query across tenants.
SELECT event_id, tenant_uuid, tenant_domain, schema_version, event_type, outcome, severity, actor_kind, subject,
       target_kind, target_id, client_id, ip, user_agent, request_id, aal, ial, acr, reason, payload, occurred_at
FROM audit_event_log
WHERE tenant_uuid = @tenant_uuid::uuid
  AND (@event_type::text = '' OR event_type = @event_type::text)
  AND (@outcome::text = '' OR outcome = @outcome::text)
  AND occurred_at < @before::timestamptz
ORDER BY occurred_at DESC, event_id DESC
LIMIT @row_limit::int;
