-- name: RecordClientSessionLink :exec
-- Appends an idempotent entry linking an active browser SSO session to a client application footprint.
-- Uses ON CONFLICT DO NOTHING to ensure zero index bloating if a client re-authorizes within the same session.
INSERT INTO client_sessions (
    tenant_id,
    session_id,
    client_id,
    associated_at
) VALUES (
    @tenant_id::uuid,
    @session_id::varchar,
    @client_id::varchar,
    @associated_at::timestamptz
)
ON CONFLICT (tenant_id, session_id, client_id) DO NOTHING;

-- name: GetApplicationsLogoutContextBySession :many
-- Resolves only the specific applications and logout URIs utilized during the active session lifecycle.
WITH tenant AS (
    SELECT id, tenant_uuid
    FROM tenants
    WHERE tenant_uuid = @tenant_uuid::uuid
    LIMIT 1
)
SELECT
    a.id,
    a.tenant_id,
    a.profile_id,
    a.group_id,
    a.application_name,
    a.is_enabled,
    a.client_id,
    a.client_secret_hash,
    a.is_dynamic,
    a.created_at,
    a.updated_at,
    a.last_used_at,
    ag.front_channel_logout_uri,
    ag.back_channel_logout_uri,
    ap.signing_algorithm
FROM client_sessions cs
JOIN tenant t ON t.tenant_uuid = cs.tenant_id
JOIN applications a ON a.tenant_id = t.id AND a.client_id = cs.client_id
JOIN application_groups ag ON ag.tenant_id = a.tenant_id AND ag.id = a.group_id
JOIN application_profiles ap ON ap.tenant_id = a.tenant_id AND ap.id = a.profile_id
WHERE cs.session_id = @session_id::varchar
  AND a.is_enabled = TRUE;

-- name: PruneClientSessionsByExpiry :exec
-- Removes the links of browser sessions that no longer exist. A link is made when the client exchanges its code, which
-- consumes the authorization code, so the link belongs to the SSO session and not to a code: it stays for as long as that
-- session does, and goes with it. Run after the expired SSO sessions are pruned, or their links wait for the next run.
DELETE FROM client_sessions cs
WHERE NOT EXISTS (
    SELECT 1 FROM sso_sessions s WHERE s.id::text = cs.session_id
);
