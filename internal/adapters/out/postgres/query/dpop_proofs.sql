-- name: ConsumeDPoPProof :execrows
-- ConsumeDPoPProof records the unique identifier (jti) of a DPoP proof until its replay window closes. It affects one
-- row when this call recorded it, and none when a live record of the same jti exists: that is a replay. A record whose
-- window has closed is taken over, so the answer does not depend on when the pruning last ran. The conflict decides
-- between requests that arrive together.
INSERT INTO dpop_proofs (
    jti,
    expires_at
)
VALUES (
    @jti,
    @expires_at::timestamptz
)
ON CONFLICT (jti) DO UPDATE
    SET expires_at = EXCLUDED.expires_at
    WHERE dpop_proofs.expires_at <= NOW();
