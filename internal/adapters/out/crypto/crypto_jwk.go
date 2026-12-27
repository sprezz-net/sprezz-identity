package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"sprezz-identity/internal/domain/model"
)

func (s *JWTSigner) JWKSForTenant(ctx context.Context, domain, scheme string) ([]map[string]any, error) {
	issuer, _, err := s.tenantIdentity(domain, scheme)
	if err != nil {
		return nil, err
	}
	keyring, err := s.getOrCreateKeyring(ctx, domain, issuer)
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	return keyring.JWKS, nil
}

// FindPublicKeyInJWKS matches a specific key ID inside a raw JWK set slice mapping
// and transforms its string coordinates back into a native compilable public key instance.
func (s *JWTSigner) FindPublicKeyInJWKS(jwks []map[string]any, kid string) (any, error) {
	var targetJWK map[string]any
	for i := range jwks {
		if kidVal, ok := jwks[i]["kid"].(string); ok && kidVal == kid {
			targetJWK = jwks[i]
			break
		}
	}

	if targetJWK == nil {
		return nil, fmt.Errorf("crypto: key ID '%s' not found inside the provided JWK set context", kid)
	}

	return publicKeyFromJWK(targetJWK)
}

// publicKeyFromJWK rebuilds the public key a JWK describes (RSA, P-256 or Ed25519). The members come from a key set or,
// for a DPoP proof, from a client, so every length is checked before it is used.
func publicKeyFromJWK(jwk map[string]any) (any, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "RSA":
		return rsaPublicKeyFromJWK(jwk)
	case "EC":
		return ecPublicKeyFromJWK(jwk)
	case "OKP":
		x, _ := jwk["x"].(string)
		crv, _ := jwk["crv"].(string)
		return parseEd25519PublicKey(crv, x)
	default:
		return nil, fmt.Errorf("crypto: unsupported cryptographic key family format '%s'", kty)
	}
}

func rsaPublicKeyFromJWK(jwk map[string]any) (*rsa.PublicKey, error) {
	modulusStr, _ := jwk["n"].(string)
	exponentStr, _ := jwk["e"].(string)

	rawN, errN := base64.RawURLEncoding.DecodeString(modulusStr)
	rawE, errE := base64.RawURLEncoding.DecodeString(exponentStr)
	if errN != nil || errE != nil || len(rawN) == 0 || len(rawE) == 0 || len(rawE) > 4 {
		return nil, fmt.Errorf("crypto: corrupted RSA public key parameters inside target JWK")
	}

	var bigE int
	for _, b := range rawE {
		bigE = (bigE << 8) | int(b)
	}

	return &rsa.PublicKey{
		// Reconstructs the mathematical modulus value safely
		N: new(big.Int).SetBytes(rawN),
		E: bigE,
	}, nil
}

func ecPublicKeyFromJWK(jwk map[string]any) (*ecdsa.PublicKey, error) {
	xStr, _ := jwk["x"].(string)
	yStr, _ := jwk["y"].(string)
	crv, _ := jwk["crv"].(string)

	rawX, errX := base64.RawURLEncoding.DecodeString(xStr)
	rawY, errY := base64.RawURLEncoding.DecodeString(yStr)
	if errX != nil || errY != nil || len(rawX) == 0 || len(rawY) == 0 || len(rawX) > p256CoordinateSize || len(rawY) > p256CoordinateSize {
		return nil, fmt.Errorf("crypto: corrupted elliptic curve public key coordinates inside target JWK")
	}

	if crv != "P-256" {
		return nil, fmt.Errorf("crypto: unsupported elliptic curve profile family '%s'", crv)
	}

	publicKeyBytes := make([]byte, 1+2*p256CoordinateSize)
	publicKeyBytes[0] = 0x04 // Uncompressed key format indicator byte
	copy(publicKeyBytes[1+p256CoordinateSize-len(rawX):1+p256CoordinateSize], rawX)
	copy(publicKeyBytes[1+2*p256CoordinateSize-len(rawY):], rawY)

	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKeyBytes)
}

// parseEd25519PublicKey reads the public key of an OKP JWK. Only the Ed25519 curve is signed with here, and the key
// must be exactly the 32 bytes the curve defines: the JWT library rejects a key of another length at verification, but
// a clear error here says what is wrong with the key set.
func parseEd25519PublicKey(crv, x string) (ed25519.PublicKey, error) {
	if crv != "Ed25519" {
		return nil, fmt.Errorf("crypto: unsupported OKP curve profile '%s'", crv)
	}
	raw, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil {
		return nil, errors.New("crypto: corrupted Ed25519 public key inside target JWK")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("crypto: an Ed25519 public key has %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func (s *JWTSigner) MarshalJWKSet(ctx context.Context, domain, scheme string) (string, error) {
	jwkSet, err := s.JWKSForTenant(ctx, domain, scheme)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{"keys": jwkSet})
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// publicKeyOf returns the public key of a private key in the form the verifier expects: pointers for RSA and ECDSA, a
// value for Ed25519, which is how the JWT library takes each. It returns nil for a key type it does not know.
func publicKeyOf(private any) any {
	switch k := private.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	default:
		return nil
	}
}

// mergeVerificationKeys appends historical verification keys to the JWKS array
// while strictly filtering out duplicate Key IDs (kids) to prevent payload corruption.
func mergeVerificationKeys(jwks []map[string]any, verKeys []model.SigningKey) []map[string]any {
	for _, k := range verKeys {
		alreadyIn := false
		for _, j := range jwks {
			if j["kid"] == k.Kid {
				alreadyIn = true
				break
			}
		}
		if !alreadyIn {
			jwks = append(jwks, k.PublicJWK)
		}
	}
	return jwks
}
