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
}
