package model

import (
	"slices"
	"time"
)

type SignatureAlgorithm string

const (
	AlgEdDSA SignatureAlgorithm = "EdDSA"
	AlgES256 SignatureAlgorithm = "ES256"
	AlgRS256 SignatureAlgorithm = "RS256"
)

// KeyState is where a signing key is in its life: staged (published, not signing yet), active (signing), demoted
// (verifying what it signed) and, after the retention, retired (gone, and not stored with its state).
type KeyState string

const (
	KeyStaged  KeyState = "staged"
	KeyActive  KeyState = "active"
	KeyDemoted KeyState = "demoted"
)

// State reports where the key is in its life.
func (k SigningKey) State() KeyState {
	switch {
	case k.IsActiveSigning:
		return KeyActive
	case !k.DemotedAt.IsZero():
		return KeyDemoted
	case !k.ActivatesAt.IsZero():
		return KeyStaged
	default:
		return KeyDemoted // a key that does not sign and was never staged is a demoted key whose date was never recorded
	}
}

// SupportedSignatureAlgorithms lists every algorithm the server can sign tokens with, in the order they are offered.
// Profile validation, the discovery document and the admin form all read it, and the signer is tested against it, so
// an algorithm cannot be offered without being signable.
func SupportedSignatureAlgorithms() []SignatureAlgorithm {
	return []SignatureAlgorithm{AlgRS256, AlgES256, AlgEdDSA}
}

// Label describes the algorithm for people choosing it, for example in the profile form.
func (a SignatureAlgorithm) Label() string {
	switch a {
	case AlgRS256:
		return "RS256 (RSA with SHA-256)"
	case AlgES256:
		return "ES256 (ECDSA with SHA-256)"
	case AlgEdDSA:
		return "EdDSA (Ed25519)"
	default:
		return string(a)
	}
}

// IsSupported reports whether the server signs tokens with the algorithm.
func (a SignatureAlgorithm) IsSupported() bool {
	return slices.Contains(SupportedSignatureAlgorithms(), a)
}

// SignatureAlgorithmNames returns the names of the algorithms, for protocol documents that list them.
func SignatureAlgorithmNames(algs []SignatureAlgorithm) []string {
	names := make([]string, 0, len(algs))
	for _, a := range algs {
		names = append(names, string(a))
	}
	return names
}

// SigningKey represents an infrastructure-agnostic cryptographic asset
// used by the OIDC control engine for signing and verifying tokens.
type SigningKey struct {
	// Kid is the unique Key ID used to identify this key in the JWKS block.
	Kid string

	// Algorithm specifies the signing algorithm (e.g., "RS256", "EdDSA").
	Algorithm string

	// PrivateKey holds the unencrypted, operational Go crypto private key structure.
	// This will dynamically cast to *rsa.PrivateKey or ed25519.PrivateKey at runtime.
	PrivateKey any

	// IsActiveSigning is true for the key that signs new tokens of its algorithm. A demoted key stays published and
	// keeps verifying the tokens it signed. Storage sets it; the signer only reads it.
	IsActiveSigning bool

	// CreatedAt is when the key was created. The keys that sign are replaced once they reach a configured age.
	CreatedAt time.Time

	// ActivatesAt is when a staged key starts signing; zero for a key that signed from its creation. A staged key is
	// published and verifies, and does not sign until this moment: clients that cache the published key set for a while
	// know it by then.
	ActivatesAt time.Time

	// DemotedAt is when the key stopped signing; zero while it still signs. A demoted key keeps verifying until it is
	// retired, which is a configured time after this moment.
	DemotedAt time.Time

	// PublicJWK contains the structured, unencrypted public parameters of the key
	// formatted cleanly for public exposure via the /.well-known/jwks.json endpoint.
	PublicJWK map[string]any

	// --- Anti-Corruption Layer Artifacts ---
	// The fields below are transient fields used explicitly by outbound storage adapters
	// to transport secured envelopes across the architectural perimeter without bloating
	// the core domain business rules.

	// RawEncryptedPrivateKey stores the AES-GCM cipher payload retrieved from or sent to storage.
	RawEncryptedPrivateKey []byte

	// CryptoNonce contains the 12-byte initialization vector (IV) used to lock/unlock this specific key.
	CryptoNonce []byte

	// SealedUnder names the wrapped data encryption key the private key was encrypted with: it is the nonce of that
	// wrapped key, which changes every time the key is wrapped again. Storage refuses to store a key whose tenant has
	// another one by then (port.ErrDEKChanged), so a key sealed with a key that was just replaced is not stored. Empty
	// means the caller does not say, and nothing is checked.
	SealedUnder []byte
}
