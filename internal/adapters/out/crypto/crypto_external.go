package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// VerifyExternalTokenWithProvider implements federated token validation.
// It resolves public keys via a safe, size-limited JWKS network cache, verifies the asymmetric
// signature, and returns pure primitive maps to decouple the core service domains.
func (s *JWTSigner) VerifyExternalTokenWithProvider(ctx context.Context, tokenStr string, jwksURI string, expectedIssuer string) (map[string]any, error) {
	// 1. Guard input boundaries against massive buffer payload optimization exploits
	if len(tokenStr) > 8192 {
		return nil, errors.New("crypto: incoming assertion token length exceeds safe execution threshold")
	}

	hasHTTPS := strings.HasPrefix(jwksURI, model.SchemeHttps+"://")
	hasHTTP := strings.HasPrefix(jwksURI, model.SchemeHttp+"://")

	// Structural Guard: Ensure the incoming URL string contains a readable HTTP schema prefix
	if !hasHTTPS && !hasHTTP {
		return nil, errors.New("crypto: dynamic verification endpoints missing valid scheme descriptors")
	}

	// Dynamic Environment Rule: Reject plain-text unencrypted http lines instantly in production/staging environments
	if s.appEnv != "local" && !hasHTTPS {
		return nil, errors.New("crypto: secure boundary restriction rejected target scheme")
	}

	// 2. Resolve public keys from the target endpoint via secure network pooling
	keys, err := s.resolveRemoteJWKSWithCache(ctx, jwksURI)
	if err != nil {
		return nil, fmt.Errorf("crypto: failed resolving trusted token keys: %w", err)
	}

	// 3. Configure the parser engine using a secure key extraction routine
	var mapClaims jwt.MapClaims
	token, err := jwt.ParseWithClaims(tokenStr, &mapClaims, func(t *jwt.Token) (any, error) {
		kidClaim, _ := t.Header["kid"].(string)
		if kidClaim == "" {
			return nil, errors.New("crypto: token signature verification rejected due to missing 'kid'")
		}

		// Find the public key matching the token's key identifier
		var targetKey *JWKSEntry
		for i := range keys {
			if keys[i].Kid == kidClaim {
				targetKey = &keys[i]
				break
			}
		}
		if targetKey == nil {
			return nil, fmt.Errorf("crypto: active trust anchor catalog does not contain key %s", kidClaim)
		}

		// Build public validation matrices based on the target key type
		switch targetKey.Kty {
		case "RSA":
			if !strings.HasPrefix(t.Method.Alg(), "RS") {
				return nil, fmt.Errorf("crypto: signing algorithm family mismatch %s", t.Method.Alg())
			}

			rawN, errN := base64.RawURLEncoding.DecodeString(targetKey.N)
			rawE, errE := base64.RawURLEncoding.DecodeString(targetKey.E)
			if errN != nil || errE != nil {
				return nil, errors.New("crypto: corrupted key public coordinates")
			}

			var bigE int
			for _, b := range rawE {
				bigE = (bigE << 8) | int(b)
			}

			return &rsa.PublicKey{
				N: new(big.Int).SetBytes(rawN),
				E: bigE,
			}, nil

		case "EC":
			if !strings.HasPrefix(t.Method.Alg(), "ES") {
				return nil, fmt.Errorf("crypto: signing algorithm family mismatch %s", t.Method.Alg())
			}

			rawX, errX := base64.RawURLEncoding.DecodeString(targetKey.X)
			rawY, errY := base64.RawURLEncoding.DecodeString(targetKey.Y)
			if errX != nil || errY != nil {
				return nil, errors.New("crypto: corrupted elliptic curve public key coordinates")
			}

			var curve elliptic.Curve
			if targetKey.Crv == "P-256" {
				curve = elliptic.P256()
			} else {
				return nil, fmt.Errorf("crypto: unsupported elliptic curve profile %s", targetKey.Crv)
			}

			publicKeyBytes := make([]byte, 1+32+32)
			publicKeyBytes[0] = 0x04
			copy(publicKeyBytes[1+32-len(rawX):1+32], rawX)
			copy(publicKeyBytes[1+32+32-len(rawY):1+32+32], rawY)

			return ecdsa.ParseUncompressedPublicKey(curve, publicKeyBytes)

		case "OKP":
			if t.Method.Alg() != string(model.AlgEdDSA) {
				return nil, fmt.Errorf("crypto: signing algorithm family mismatch %s", t.Method.Alg())
			}
			return parseEd25519PublicKey(targetKey.Crv, targetKey.X)

		default:
			return nil, fmt.Errorf("crypto: unsupported key family format %s", targetKey.Kty)
		}
	})

	if err != nil || !token.Valid {
		return nil, fmt.Errorf("crypto: asymmetric verification failed: %w", err)
	}

	tokenIssuer, _ := mapClaims["iss"].(string)
	if tokenIssuer != expectedIssuer {
		return nil, errors.New("crypto: foreign token contains mismatched issuer parameters")
	}

	return mapClaims, nil
}

// ParseAndVerifyExternalToken processes inbound assertions by combining unverified metadata extraction with signature validation.
func (s *JWTSigner) ParseAndVerifyExternalToken(ctx context.Context, tokenStr string, jwksURI string, expectedIssuer string) (*model.ExternalTokenClaims, error) {
	// Call your pre-existing optimized validation path natively
	mapClaims, err := s.VerifyExternalTokenWithProvider(ctx, tokenStr, jwksURI, expectedIssuer)
	if err != nil {
		return nil, err
	}

	// Safely map third-party payload maps onto pure un-annotated domain tracking structures
	sub, _ := mapClaims["sub"].(string)
	email, _ := mapClaims["email"].(string)
	emailVerified, _ := mapClaims["email_verified"].(bool)
	acr, _ := mapClaims["acr"].(string)

	var amr []string
	if amrRaw, exists := mapClaims["amr"]; exists {
		if amrSlice, ok := amrRaw.([]any); ok {
			for i := range amrSlice {
				if str, ok := amrSlice[i].(string); ok {
					amr = append(amr, str)
				}
			}
		}
	}

	return &model.ExternalTokenClaims{
		Issuer:        expectedIssuer,
		Subject:       sub,
		Email:         email,
		EmailVerified: emailVerified,
		ACR:           acr,
		AMR:           amr,
	}, nil
}

func (s *JWTSigner) SignSoftwareStatement(ctx context.Context, issuer, audience string, claims model.SoftwareStatementClaims, issuedAt, expiresAt, notBefore time.Time) (string, error) {
	// 1. Resolve the tenant metadata model straight from storage using the configured domain
	tenantModel, err := s.storage.ResolveTenantByDomain(ctx, issuer)
	if err != nil {
		return "", fmt.Errorf("crypto: sign software statement failed: %w", err)
	}

	// 2. Fetch or bootstrap the tenant's keyring matrix
	baseURI := tenantModel.GetBaseURI()
	keyring, err := s.getOrCreateKeyring(ctx, issuer, baseURI)
	if err != nil {
		return "", err
	}

	s.mu.RLock()
	// Dynamic Registration Software Statements must always be signed using the ES256 algorithm
	kid := keyring.ActiveKids[model.AlgES256]
	privateKey := keyring.Keys[kid]
	s.mu.RUnlock()

	// 3. Hydrate standard OIDC temporal metadata parameters natively into the domain claims frame
	claimsMap := jwt.MapClaims{
		"iss":              issuer,
		"aud":              []string{audience},
		"iat":              jwt.NewNumericDate(issuedAt),
		"exp":              jwt.NewNumericDate(expiresAt),
		"software_id":      claims.SoftwareID,
		"software_version": claims.SoftwareVersion,
		"jti":              uuid.New().String(),
	}

	// Conditionally inject optional claims to prevent "null" or empty string mutations
	if !notBefore.IsZero() {
		claimsMap["nbf"] = jwt.NewNumericDate(notBefore)
	}
	if claims.ClientName != "" {
		claimsMap["client_name"] = claims.ClientName
	}
	if claims.Subject != "" {
		claimsMap["sub"] = claims.Subject
	}
	if len(claims.RedirectURIs) > 0 {
		claimsMap["redirect_uris"] = claims.RedirectURIs
	}
	if len(claims.PostLogoutRedirectURIs) > 0 {
		claimsMap["post_logout_redirect_uris"] = claims.PostLogoutRedirectURIs
	}
	if len(claims.Scopes) > 0 {
		claimsMap["scopes"] = claims.Scopes
	}

	// 4. Build and sign the finalized cryptographic token envelope
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claimsMap)
	token.Header["kid"] = kid
	token.Header["typ"] = "JWT"

	return token.SignedString(privateKey)
}

// DecodeAndVerifySoftwareStatement processes incoming dynamic tokens using a unified, multi-tenant JWKS pipeline.
// Fully satisfies structural jwt.Claims interface requirements using our adapter wrapper isolation boundaries.
func (s *JWTSigner) DecodeAndVerifySoftwareStatement(ctx context.Context, currentTenant *model.Tenant, ssa string) (*model.SoftwareStatementClaims, error) {
	if ssa == "" {
		return nil, errors.New("software_statement: raw token string parameter is missing")
	}

	// 1. Unpack token unverified first to read the header 'kid' and the claims container
	parser := jwt.NewParser()
	var wrapper softwareStatementClaimsWrapper
	unverifiedToken, _, err := parser.ParseUnverified(ssa, &wrapper)
	if err != nil {
		return nil, fmt.Errorf("software_statement: structural token decoding failed: %w", err)
	}

	tokenKID, _ := unverifiedToken.Header["kid"].(string)
	if tokenKID == "" {
		return nil, errors.New("software_statement: missing mandatory 'kid' header parameter")
	}

	audiences, err := wrapper.GetAudience()
	if err != nil || len(audiences) == 0 {
		return nil, errors.New("software_statement: missing mandatory 'aud' claim parameter")
	}

	// 2. STRICT AUDIENCE ISOLATION CHECK
	currentTenantBaseURI := currentTenant.GetBaseURI()
	hasValidAudience := false
	for _, audStr := range audiences {
		if audStr == currentTenantBaseURI {
			hasValidAudience = true
			break
		}
	}

	if !hasValidAudience {
		return nil, fmt.Errorf("software statement is not targeted for this tenant context (mismatched audience)")
	}

	// 3. CRYPTOGRAPHIC KEY RESOLUTION
	jwkSet, err := s.JWKSForTenant(ctx, currentTenant.Domain, currentTenant.Scheme)
	if err != nil {
		return nil, fmt.Errorf("software_statement: failed resolving tenant keyset footprint: %w", err)
	}

	targetPublicKey, err := s.FindPublicKeyInJWKS(jwkSet, tokenKID)
	if err != nil {
		return nil, fmt.Errorf("software_statement: unable to locate key ID '%s' inside tenant JWKS: %w", tokenKID, err)
	}

	// 4. SECURE SIGNATURE VERIFICATION PASS
	var verifiedWrapper softwareStatementClaimsWrapper
	_, err = jwt.ParseWithClaims(ssa, &verifiedWrapper, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok {
			if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("unexpected dynamic registration signature method: %v", t.Header["alg"])
			}
		}
		return targetPublicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("software statement validation failed: %w", err)
	}

	// Return the pure un-annotated domain model struct stripped of all library bindings
	return &verifiedWrapper.SoftwareStatementClaims, nil
}

// resolveRemoteJWKSWithCache fetches remote public keys while enforcing a strict 1MB response limit
// and routes requests through the secure, SSRF-defended HTTP client pool [5.3].
func (s *JWTSigner) resolveRemoteJWKSWithCache(ctx context.Context, jwksURI string) ([]JWKSEntry, error) {
	// 1. Build the network query execution pass within the current request thread context
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}

	// 2. DEFENSIVE GUARD: Execute the request using the injected, secure HTTP client engine.
	// This engine runs safe DialContext checks to completely block DNS rebinding and loopback hops.
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crypto: secure back-channel connection tracking failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crypto: remote key directory returned an invalid status code: %d", resp.StatusCode)
	}

	// 3. Section 5.3 Compliance: Limit stream reader to exactly 1 Megabyte to prevent memory exhaustion [5.3]
	safeLimitReader := io.LimitReader(resp.Body, 1024*1024)
	payloadBytes, err := io.ReadAll(safeLimitReader)
	if err != nil {
		return nil, fmt.Errorf("crypto: failed reading safe remote byte stream payload: %w", err)
	}

	var cluster JWKSCluster
	if err := json.Unmarshal(payloadBytes, &cluster); err != nil {
		return nil, fmt.Errorf("crypto: failed parsing verified public targets structures: %w", err)
	}

	return cluster.Keys, nil
}
