package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// dpopProofType is the "typ" header of a DPoP proof (RFC 9449 section 4.2).
	dpopProofType = "dpop+jwt"
	// maxDPoPProofSize bounds what is parsed: a proof is a header, a few claims and a key, well under this.
	maxDPoPProofSize = 8 << 10
	// minRSAModulusBits is the smallest RSA key a proof may be signed with.
	minRSAModulusBits = 2048
	// maxRSAExponent keeps the exponent of a client key within what the verifier handles without a cost to us.
	maxRSAExponent = 1<<31 - 1
)

// privateJWKMembers are the members that make a JWK a private key (RFC 7517 and RFC 7518). A proof carries a public key.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// VerifyDPoPProof verifies a DPoP proof JWT (RFC 9449 section 4.3, the checks that concern the proof itself): the
// "typ" is dpop+jwt, the algorithm is one this server supports (never "none" or a MAC), the signature verifies with the
// public key of the "jwk" header, and that key holds no private part. The key is the client's own, so its type must fit
// the algorithm, and a weak RSA key is refused.
func (s *JWTSigner) VerifyDPoPProof(proof string) (*model.DPoPProof, error) {
	if proof == "" || len(proof) > maxDPoPProofSize {
		return nil, errors.New("crypto: the dpop proof is empty or too large")
	}

	var key any
	claims := jwt.MapClaims{}
	_, err := jwt.NewParser(
		jwt.WithValidMethods(model.SignatureAlgorithmNames(model.SupportedSignatureAlgorithms())),
		// The age of the proof is the caller's to judge: it knows the request and the clock.
		jwt.WithoutClaimsValidation(),
	).ParseWithClaims(proof, &claims, func(t *jwt.Token) (any, error) {
		var err error
		key, err = dpopProofKey(t)
		return key, err
	})
	if err != nil {
		return nil, fmt.Errorf("crypto: invalid dpop proof: %w", err)
	}

	thumbprint, err := jwkThumbprint(key)
	if err != nil {
		return nil, err
	}
	return dpopProofFrom(claims, thumbprint)
}

// dpopProofKey takes the key out of the header of a proof and checks it fits the header around it.
func dpopProofKey(t *jwt.Token) (any, error) {
	if typ, _ := t.Header["typ"].(string); typ != dpopProofType {
		return nil, fmt.Errorf("the typ header is %q, not %q", typ, dpopProofType)
	}
	jwk, ok := t.Header["jwk"].(map[string]any)
	if !ok {
		return nil, errors.New("the jwk header is missing")
	}
	for _, member := range privateJWKMembers {
		if _, present := jwk[member]; present {
			return nil, errors.New("the jwk header holds a private key")
		}
	}

	key, err := publicKeyFromJWK(jwk)
	if err != nil {
		return nil, err
	}
	return key, keyFitsMethod(key, t.Method)
}

// keyFitsMethod refuses a key of another family than the algorithm of the proof (the JWT library does so too; the check
// here gives a clear reason) and an RSA key that is too small to be trusted.
func keyFitsMethod(key any, method jwt.SigningMethod) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if _, ok := method.(*jwt.SigningMethodRSA); !ok {
			return fmt.Errorf("an RSA key does not fit %s", method.Alg())
		}
		if k.N.BitLen() < minRSAModulusBits || k.E < 3 || k.E > maxRSAExponent || k.E%2 == 0 {
			return errors.New("the RSA key is too weak")
		}
	case *ecdsa.PublicKey:
		if _, ok := method.(*jwt.SigningMethodECDSA); !ok {
			return fmt.Errorf("an EC key does not fit %s", method.Alg())
		}
	case ed25519.PublicKey:
		if _, ok := method.(*jwt.SigningMethodEd25519); !ok {
			return fmt.Errorf("an OKP key does not fit %s", method.Alg())
		}
	default:
		return errors.New("unsupported key type")
	}
	return nil
}

// dpopProofFrom reads the claims every proof must carry (RFC 9449 section 4.2).
func dpopProofFrom(claims jwt.MapClaims, thumbprint string) (*model.DPoPProof, error) {
	jti, _ := claims["jti"].(string)
	htm, _ := claims["htm"].(string)
	htu, _ := claims["htu"].(string)
	ath, _ := claims["ath"].(string)
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil || jti == "" || htm == "" || htu == "" {
		return nil, errors.New("crypto: the dpop proof lacks jti, htm, htu or iat")
	}

	return &model.DPoPProof{
		JKT:             thumbprint,
		TokenID:         jti,
		Method:          htm,
		URL:             htu,
		IssuedAt:        time.Unix(iat.Unix(), 0).UTC(),
		AccessTokenHash: ath,
	}, nil
}

// jwkThumbprint is the RFC 7638 SHA-256 thumbprint of a public key, base64url encoded. It is computed from the key and
// not from the text the client sent, so a key written another way (padded, with leading zeros) has the one thumbprint
// it is known by. The members are those the RFC names, in lexicographic order, with no whitespace.
func jwkThumbprint(key any) (string, error) {
	var canonical string
	switch k := key.(type) {
	case *rsa.PublicKey:
		canonical = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`,
			base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			base64.RawURLEncoding.EncodeToString(k.N.Bytes()))
	case *ecdsa.PublicKey:
		// Bytes is 0x04, then X and Y at their full 32 bytes: the form RFC 7518 section 6.2.1.2 asks for.
		point, err := k.Bytes()
		if err != nil || len(point) != 1+2*p256CoordinateSize {
			return "", errors.New("crypto: the elliptic curve key cannot be encoded")
		}
		canonical = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
			base64.RawURLEncoding.EncodeToString(point[1:1+p256CoordinateSize]),
			base64.RawURLEncoding.EncodeToString(point[1+p256CoordinateSize:]))
	case ed25519.PublicKey:
		canonical = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, base64.RawURLEncoding.EncodeToString(k))
	default:
		return "", errors.New("crypto: unsupported key type for a thumbprint")
	}

	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
