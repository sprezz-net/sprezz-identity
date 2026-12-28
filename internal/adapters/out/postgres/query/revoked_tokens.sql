-- name: RevokeToken :exec
-- Registers a unique token identifier in the real-time blacklist registry. Revoking a token again is not an error, and it
-- keeps the later of the two expiries: a revocation is never shortened by another one, so a token is not freed before
-- the latest moment it was listed until.
INSERT INTO revoked_tokens (
    token_id,
    expires_at
)
VALUES (
    @token_id::varchar,
    @expires_at::timestamptz
)
ON CONFLICT (token_id) DO UPDATE
    SET expires_at = GREATEST(revoked_tokens.expires_at, EXCLUDED.expires_at);

-- name: IsTokenRevoked :one
-- Checks the real-time token blacklist registry to confirm active revocation states.
-- Discards expired block rows automatically by comparing against the database clock.
SELECT EXISTS (
    SELECT 1
    FROM revoked_tokens
    WHERE token_id = @token_id::varchar
      AND expires_at > NOW()
) AS is_revoked;
