-- name: PruneExpiredRevokedTokens :exec
-- PruneExpiredRevokedTokens purges records from the blacklisted token cache
-- that have outlived their validation window threshold.
DELETE FROM revoked_tokens WHERE expires_at <= NOW();

-- name: PruneExpiredAuthSessions :exec
-- PruneExpiredAuthSessions evicts old backplane authorization code session keys
-- that have naturally expired without being consumed.
DELETE FROM auth_sessions WHERE expires_at <= NOW();

-- name: PruneExpiredInteractionSessions :exec
-- PruneExpiredInteractionSessions clears out stale login and authorization panel
-- interaction wizard states after their tracking deadline passes.
DELETE FROM interaction_sessions WHERE expires_at <= NOW();

-- name: PruneExpiredPushedAuthRequests :exec
-- PruneExpiredPushedAuthRequests wipes out stale PAR endpoints from memory
-- that were initiated but never exchanged for an authorization path.
DELETE FROM pushed_authorization_requests WHERE expires_at <= NOW();

-- name: PruneExpiredDPoPProofs :exec
-- PruneExpiredDPoPProofs drops old device-binding proof thumbprints
-- whose replay protection time windows have closed.
DELETE FROM dpop_proofs WHERE expires_at <= NOW();

-- name: SweepExpiredSSOSessions :many
-- SweepExpiredSSOSessions removes the browser sessions past their absolute or idle deadline, as PruneExpiredSSOSessions does, and
-- says how many signed-in sessions ended of each kind for each tenant. One statement, so each session is removed and counted by
-- exactly one node when several sweep at once. A pending session is a sign-in that was never finished: it is removed and not
-- counted, because it is not a session that ended. A session past both deadlines is counted as absolute, the one that would have
-- ended it whatever the user did.
WITH swept AS (
    DELETE FROM sso_sessions
    WHERE expires_at <= NOW() OR idle_expires_at <= NOW()
    RETURNING tenant_id, state, (expires_at <= NOW()) AS absolute
)
SELECT t.tenant_uuid,
       t.domain_name,
       CASE WHEN s.absolute THEN 'absolute' ELSE 'idle' END::text AS reason,
       count(*)::bigint AS sessions
FROM swept s
JOIN tenants t ON t.id = s.tenant_id
WHERE s.state = 'ACTIVE'
GROUP BY t.tenant_uuid, t.domain_name, s.absolute;
