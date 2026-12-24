package model

import "time"

// The authentication schemes, and the token_type of a token response, a bearer or a DPoP-bound access token has (RFC 6750
// and RFC 9449).
const (
	TokenSchemeBearer = "Bearer"
	TokenSchemeDPoP   = "DPoP"
)

// DPoPProof is what a DPoP proof JWT (RFC 9449) says, once its signature has been verified against the key it carries.
// Whether it is also right for this request (method, URL, age, access token, replay) is for the caller to decide.
type DPoPProof struct {
	// JKT is the RFC 7638 SHA-256 thumbprint of the public key the proof is signed with: the value a token is bound to.
	JKT string
	// TokenID is the jti, unique per proof, used to refuse a replay.
	TokenID string
	// Method and URL are the htm and htu claims: the request the proof was made for.
	Method string
	URL    string
	// IssuedAt is the iat claim.
	IssuedAt time.Time
	// AccessTokenHash is the ath claim, the base64url SHA-256 of the access token the proof accompanies. It is empty
	// when the proof was made for a token request.
	AccessTokenHash string
}
