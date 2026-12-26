package port

import (
	"context"
	"time"

	"sprezz-identity/internal/domain/model"
)

// Crypto isolates all cryptographic token management, credential hashing, and
// signature signing assertions from the core application layer.
type Crypto interface {
	// --- Stateless Token Serialization & Signing Tracks ---
	SignAccessToken(ctx context.Context, claims model.TokenClaims, alg model.SignatureAlgorithm) (string, error)
	SignIDToken(ctx context.Context, claims model.OIDCTokenClaims, grantedScopes []string, alg model.SignatureAlgorithm) (string, error)
	SignLogoutToken(ctx context.Context, claims model.LogoutTokenClaims, alg model.SignatureAlgorithm) (string, error)

	// Hashes and signs on-demand administrative dynamic registration assertions
	SignSoftwareStatement(ctx context.Context, issuer, audience string, claims model.SoftwareStatementClaims, issuedAt, expiresAt, notBefore time.Time) (string, error)
	// DecodeAndVerifySoftwareStatement parses and validates an incoming software statement token string
	// against the live cryptographically isolated keyset parameters of the active tenant.
	DecodeAndVerifySoftwareStatement(ctx context.Context, tenant *model.Tenant, ssa string) (*model.SoftwareStatementClaims, error)

	// --- Inbound Token Verification & Validation Layers ---
	VerifyToken(tokenStr string) (map[string]any, error)
	// VerifyLogoutHint verifies an id_token_hint presented to the end-session endpoint. The signature and issuer must
	// be ours, but the token may have expired: OpenID Connect RP-Initiated Logout 1.0 says a provider should accept
	// an expired ID token as a hint, because the user signs out long after the token was issued. Use it for nothing
	// else; VerifyToken is the strict check.
	VerifyLogoutHint(tokenStr string) (map[string]any, error)
	VerifyExternalTokenWithProvider(ctx context.Context, tokenStr string, jwksURI string, expectedIssuer string) (map[string]any, error)
	// ParseAndVerifyExternalToken abstracts unverified inspection, dynamic JWKS lookups,
	// and full cryptographic validation of an inbound third-party assertion token string.
	ParseAndVerifyExternalToken(ctx context.Context, tokenStr string, jwksURI string, expectedIssuer string) (*model.ExternalTokenClaims, error)
	// VerifyDPoPProof verifies a DPoP proof JWT (RFC 9449): it is typed dpop+jwt, signed with an algorithm this server
	// supports and with the public key in its own jwk header, and that key holds no private part. It returns what the
	// proof says, with the thumbprint of its key. Any error means the proof is not valid. The request it was made for
	// (method, URL, age, access token) and replay are not judged here.
	VerifyDPoPProof(proof string) (*model.DPoPProof, error)
	// ExtractUnverifiedMetadata reads the basic tracking fields from an incoming
	// unverified third-party token string to assist with downstream provider routing.
	ExtractUnverifiedMetadata(tokenStr string) (issuer string, email string, err error)
	// ExtractUnverifiedRevocationMetadata reads the token identifier and bound client parameters
	// out of an unverified token string to validate ownership properties safely during revocation sweeps.
	ExtractUnverifiedRevocationMetadata(tokenStr string) (tokenID string, clientID string, err error)

	// --- Platform Key Management Registers ---
	// MaintainKeys keeps the signing keys of every tenant moving: it stages the next keys of the tenants whose signing
	// keys reached rotationInterval of age (published at once, signing leadTime later), starts signing with the staged
	// keys whose time has come, and retires the keys demoted longer than retention ago. Every node can run it at the
	// same time. It returns what it did.
	MaintainKeys(ctx context.Context, policy KeyPolicy) (KeyMaintenance, error)
	MarshalJWKSet(ctx context.Context, domain string, scheme string) (string, error)
	JWKSForTenant(ctx context.Context, domain string, scheme string) ([]map[string]any, error)
	// FindPublicKeyInJWKS matches a specific 'kid' within a tenant's JWK set
	// and reconstructs it into a compilable Go public key object.
	FindPublicKeyInJWKS(jwks []map[string]any, kid string) (any, error)

	// --- Digests the protocols define (SHA-256, base64url without padding) ---
	// PKCEChallenge is the S256 code_challenge of a code_verifier (RFC 7636 section 4.2).
	PKCEChallenge(verifier string) string
	// VerifyPKCEVerifier reports whether the S256 of verifier is challenge, comparing in constant time. It judges the
	// digest only: the format of the verifier is a rule of the domain (model.ValidateCodeVerifierFormat), checked first.
	VerifyPKCEVerifier(challenge, verifier string) bool
	// HashAccessToken is the ath claim of a DPoP proof for an access token (RFC 9449 section 4.2).
	HashAccessToken(accessToken string) string

	// HashSessionSecret is the value stored for a browser session secret: the SHA-256 of the secret as it appears in the
	// cookie, 32 bytes. The secret is 256 bits of randomness, so a fast hash is right (a slow one protects low-entropy
	// passwords, which this is not), and the database is asked for the hash, never the secret. The value must not change:
	// every session that is live holds its hash.
	HashSessionSecret(secret string) []byte

	// --- Argon2id Secure Password Invariant Helpers ---
	HashCredential(secret string) (string, error)
	CompareCredential(hashedSecret, plainSecret string) (bool, error)
	// CompareAgainstDummy spends the time of a credential comparison on a hash that matches nothing. Call it on every path
	// that refuses a credential before a stored hash was compared (unknown user, unknown client, missing secret), so that
	// the time to answer does not tell what exists. The cost is that of CompareCredential for a hash made by
	// HashCredential.
	CompareAgainstDummy(plainSecret string)
}

// KeyPolicy is how the signing keys of every tenant are kept.
type KeyPolicy struct {
	// RotationInterval is how old the keys that sign may get before their successors are created.
	RotationInterval time.Duration
	// LeadTime is how long a new key is published before it starts signing. It has to cover how long clients keep a copy
	// of the published key set.
	LeadTime time.Duration
	// Retention is how long a demoted key keeps verifying.
	Retention time.Duration
}

// KeyMaintenance reports what one run of MaintainKeys did.
type KeyMaintenance struct {
	Staged    int   // tenants whose next keys were created
	Activated int64 // keys that started signing
	Retired   int64 // keys that stopped verifying
}
