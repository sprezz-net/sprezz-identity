package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/model"
)

// p256CoordinateSize is the length in bytes of a coordinate of a P-256 point.
const p256CoordinateSize = 32

// generatedKey is one freshly generated key pair with everything needed to store it and to put it in the keyring.
type generatedKey struct {
	alg     model.SignatureAlgorithm
	kid     string
	private any
	public  any
	jwk     map[string]any
}

// keySet is the keys one generation step produces, in the form the keyring and the storage port need.
type keySet struct {
	keys    []generatedKey
	records []model.SigningKey
}

// jwks returns the public JWKs of the set.
func (k keySet) jwks() []map[string]any {
	out := make([]map[string]any, 0, len(k.keys))
	for _, key := range k.keys {
		out = append(out, key.jwk)
	}
	return out
}

// generateKeySet creates the signing keys of a tenant, one per supported algorithm: the key IDs are derived from the
// issuer, the algorithm and a random suffix, the private keys are sealed with the tenant's DEK and the public parts are
// built as JWKs. It is what both a tenant's first keys and every rotation use.
func (s *JWTSigner) generateKeySet(issuer string, dek tenantKey) (keySet, error) {
	return s.generateKeysFor(issuer, model.SupportedSignatureAlgorithms(), dek)
}

// keySuffix is what tells the key IDs of two key sets of a tenant apart: 8 random bytes. It is not the time. The clock
// of the server truncates to whole seconds, as the dates of a JWT are, so a suffix made of it repeated within a second and
// the second set was refused by the one row per key ID of a tenant. Nothing reads a key ID but by comparing it whole.
func keySuffix() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate a key id suffix: %w", err)
	}
	return "-" + hex.EncodeToString(b), nil
}

// generateKeysFor creates a key of each of the given algorithms, sealed with the tenant's DEK.
func (s *JWTSigner) generateKeysFor(issuer string, algs []model.SignatureAlgorithm, dek tenantKey) (keySet, error) {
	suffix, err := keySuffix()
	if err != nil {
		return keySet{}, err
	}
	var set keySet
	for _, alg := range algs {
		key, err := s.generateKey(issuer, alg, suffix)
		if err != nil {
			return keySet{}, err
		}
		record, err := s.sealKey(key, dek)
		if err != nil {
			return keySet{}, err
		}
		set.keys = append(set.keys, key)
		set.records = append(set.records, record)
	}
	return set, nil
}

// generateKey creates one key pair of an algorithm, with its key ID and its public JWK.
func (s *JWTSigner) generateKey(issuer string, alg model.SignatureAlgorithm, suffix string) (generatedKey, error) {
	kid, err := s.newKid(issuer, alg, suffix)
	if err != nil {
		return generatedKey{}, err
	}
	switch alg {
	case model.AlgRS256:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return generatedKey{}, fmt.Errorf("generate rsa key: %w", err)
		}
		jwk, err := s.buildRSAJWK(kid, key)
		return generatedKey{alg: alg, kid: kid, private: key, public: &key.PublicKey, jwk: jwk}, err
	case model.AlgES256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return generatedKey{}, fmt.Errorf("generate ecdsa key: %w", err)
		}
		return generatedKey{alg: alg, kid: kid, private: key, public: &key.PublicKey, jwk: s.buildECJWK(kid, key)}, nil
	case model.AlgEdDSA:
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return generatedKey{}, fmt.Errorf("generate ed25519 key: %w", err)
		}
		return generatedKey{alg: alg, kid: kid, private: key, public: pub, jwk: s.buildOKPJWK(kid, pub)}, nil
	default:
		return generatedKey{}, fmt.Errorf("no key generation for algorithm %s", alg)
	}
}

// newKid builds the key ID of an algorithm for an issuer.
func (s *JWTSigner) newKid(issuer string, alg model.SignatureAlgorithm, suffix string) (string, error) {
	base, err := s.tenantKeyID(issuer, alg)
	if err != nil {
		return "", fmt.Errorf("compute the %s key identifier: %w", alg, err)
	}
	return base + suffix, nil
}

// sealKey wraps the private key with the tenant DEK and returns the record the storage port stores. Encryption errors
// are returned: storing a key that was not wrapped would lose it.
func (s *JWTSigner) sealKey(k generatedKey, dek tenantKey) (model.SigningKey, error) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k.private)
	if err != nil {
		return model.SigningKey{}, fmt.Errorf("marshal the %s private key: %w", k.alg, err)
	}
	ciphertext, nonce, err := s.encrypt(pkcs8, dek.key)
	if err != nil {
		return model.SigningKey{}, fmt.Errorf("encrypt the %s private key: %w", k.alg, err)
	}
	return model.SigningKey{
		Kid: k.kid, Algorithm: string(k.alg), PublicJWK: k.jwk, IsActiveSigning: true, CreatedAt: s.clock.Now(),
		RawEncryptedPrivateKey: ciphertext, CryptoNonce: nonce, SealedUnder: dek.nonce,
	}, nil
}

func (s *JWTSigner) tenantIdentity(domain, scheme string) (string, string, error) {
	if domain == "" {
		return "", "", errors.New("domain cannot be empty")
	}
	issuer := strings.TrimSuffix(domain, "/")
	issuer = strings.TrimPrefix(issuer, model.SchemeHttps+"://")
	issuer = strings.TrimPrefix(issuer, model.SchemeHttp+"://")
	issuer = scheme + "://" + issuer
	kid, err := s.tenantKeyID(issuer, model.AlgRS256)
	if err != nil {
		return "", "", err
	}
	return issuer, kid, nil
}

func (s *JWTSigner) tenantKeyID(domain string, alg model.SignatureAlgorithm) (string, error) {
	if domain == "" {
		return "", errors.New("domain cannot be empty")
	}
	domain = strings.TrimPrefix(domain, model.SchemeHttps+"://")
	domain = strings.TrimPrefix(domain, model.SchemeHttp+"://")
	kidHash := sha256.Sum256(fmt.Appendf(nil, "%s-%s", domain, alg))
	return fmt.Sprintf("kid-%s-%x", strings.ToLower(string(alg)), kidHash[:16]), nil
}

func (s *JWTSigner) buildRSAJWK(kid string, privateKey *rsa.PrivateKey) (map[string]any, error) {
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	publicKey, err := x509.ParsePKIXPublicKey(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	rsaPublic, ok := publicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type")
	}
	modulus := base64.RawURLEncoding.EncodeToString(rsaPublic.N.Bytes())
	exponent := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   modulus,
		"e":   exponent,
	}, nil
}

func (s *JWTSigner) buildECJWK(kid string, privateKey *ecdsa.PrivateKey) map[string]any {
	// RFC 7518 section 6.2.1.2: a coordinate has the full 32 bytes, with its leading zeros.
	x := base64.RawURLEncoding.EncodeToString(privateKey.X.FillBytes(make([]byte, p256CoordinateSize)))
	y := base64.RawURLEncoding.EncodeToString(privateKey.Y.FillBytes(make([]byte, p256CoordinateSize)))
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"kid": kid,
		"use": "sig",
		"alg": "ES256",
		"x":   x,
		"y":   y,
	}
}

// buildOKPJWK builds the public JWK of an Ed25519 key as RFC 8037 defines it: key type OKP, curve Ed25519 and the 32
// bytes of the public key in x.
func (s *JWTSigner) buildOKPJWK(kid string, publicKey ed25519.PublicKey) map[string]any {
	return map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"kid": kid,
		"use": "sig",
		"alg": "EdDSA",
		"x":   base64.RawURLEncoding.EncodeToString(publicKey),
	}
}
