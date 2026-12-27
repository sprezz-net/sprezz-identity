package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/model"

	"github.com/golang-jwt/jwt/v5"
)

// signingMethod returns the JWT signing method of an algorithm. An algorithm without one is an error: falling back to
// another method would sign the token with a different algorithm than the profile asked for, and label it as such.
func signingMethod(alg model.SignatureAlgorithm) (jwt.SigningMethod, error) {
	switch alg {
	case model.AlgRS256:
		return jwt.SigningMethodRS256, nil
	case model.AlgES256:
		return jwt.SigningMethodES256, nil
	case model.AlgEdDSA:
		return jwt.SigningMethodEdDSA, nil
	default:
		return nil, fmt.Errorf("unsupported signing algorithm %s", alg)
	}
}

// signingMaterial returns what signs a token of an algorithm: the ID of the active key, its private key and the JWT
// signing method. A tenant without an active key of the algorithm is an error, not a token signed with another key.
func (s *JWTSigner) signingMaterial(keyring *tenantKeyring, alg model.SignatureAlgorithm) (string, any, jwt.SigningMethod, error) {
	method, err := signingMethod(alg)
	if err != nil {
		return "", nil, nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	kid, ok := keyring.ActiveKids[alg]
	if !ok {
		return "", nil, nil, fmt.Errorf("the tenant has no active %s signing key", alg)
	}
	privateKey, ok := keyring.Keys[kid]
	if !ok {
		return "", nil, nil, fmt.Errorf("the active %s signing key %s is not loaded", alg, kid)
	}
	return kid, privateKey, method, nil
}

// SignAccessToken maps the pure model.TokenClaims struct directly to the jwt signing chain.
func (s *JWTSigner) SignAccessToken(ctx context.Context, claims model.TokenClaims, alg model.SignatureAlgorithm) (string, error) {
	if !alg.IsSupported() {
		return "", fmt.Errorf("unsupported signing algorithm %s", alg)
	}

	issuer := strings.TrimSuffix(claims.Issuer, "/")
	if issuer == "" {
		return "", errors.New("cannot sign access token: issuer claim is mandatory")
	}
	tenant := strings.TrimPrefix(issuer, model.SchemeHttps+"://")
	tenant = strings.TrimPrefix(tenant, model.SchemeHttp+"://")

	keyring, err := s.getOrCreateKeyring(ctx, tenant, issuer)
	if err != nil {
		return "", err
	}

	kid, privateKey, method, err := s.signingMaterial(keyring, alg)
	if err != nil {
		return "", err
	}

	// The library natively marshals your structured type fields using Go's JSON metadata tags
	token := jwt.NewWithClaims(method, &accessTokenClaimsWrapper{TokenClaims: claims})
	token.Header["kid"] = kid
	token.Header["typ"] = "at+jwt" // RFC 9068 spec-compliant explicit access token indicator profile

	return token.SignedString(privateKey)
}

// idTokenType is the "typ" header of an ID token, which VerifyLogoutHint insists on.
const idTokenType = "JWT"

// SignIDToken signs OIDC identity statements while enforcing scope-dependent user privacy gates.
func (s *JWTSigner) SignIDToken(ctx context.Context, claims model.OIDCTokenClaims, grantedScopes []string, alg model.SignatureAlgorithm) (string, error) {
	if !alg.IsSupported() {
		return "", fmt.Errorf("unsupported signing algorithm %s", alg)
	}

	issuer := claims.Issuer
	if issuer == "" {
		return "", errors.New("cannot sign id token: issuer claim is mandatory")
	}
	issuer = strings.TrimSuffix(issuer, "/")
	tenant := strings.TrimPrefix(issuer, model.SchemeHttps+"://")
	tenant = strings.TrimPrefix(tenant, model.SchemeHttp+"://")

	keyring, err := s.getOrCreateKeyring(ctx, tenant, issuer)
	if err != nil {
		return "", err
	}

	kid, privateKey, method, err := s.signingMaterial(keyring, alg)
	if err != nil {
		return "", err
	}

	// Execute user data minimization scope filtering natively inside the infrastructure layer
	filteredClaims := claims.FilterByScope(grantedScopes)

	// Passes the structured domain object directly into the library claims pipeline
	token := jwt.NewWithClaims(method, &oidcTokenClaimsWrapper{OIDCTokenClaims: filteredClaims})
	token.Header["kid"] = kid
	token.Header["typ"] = idTokenType

	return token.SignedString(privateKey)
}

// SignLogoutToken signs back-channel session revocation tokens according to OIDC Back-Channel Logout profiles.
func (s *JWTSigner) SignLogoutToken(ctx context.Context, claims model.LogoutTokenClaims, alg model.SignatureAlgorithm) (string, error) {
	if !alg.IsSupported() {
		return "", fmt.Errorf("unsupported signing algorithm %s", alg)
	}

	issuer := claims.Issuer
	if issuer == "" {
		return "", errors.New("cannot sign logout token: issuer claim is mandatory")
	}
	issuer = strings.TrimSuffix(issuer, "/")
	tenant := strings.TrimPrefix(issuer, model.SchemeHttps+"://")
	tenant = strings.TrimPrefix(tenant, model.SchemeHttp+"://")

	keyring, err := s.getOrCreateKeyring(ctx, tenant, issuer)
	if err != nil {
		return "", err
	}

	kid, privateKey, method, err := s.signingMaterial(keyring, alg)
	if err != nil {
		return "", err
	}

	// Assemble back-channel logout payload requirements using primitive mappings natively
	logoutMapClaims := jwt.MapClaims{
		"iss":    issuer,
		"sub":    claims.Subject,
		"aud":    claims.Audience,
		"jti":    claims.TokenID,
		"iat":    claims.IssuedAt,
		"events": claims.Events,
	}

	// Conditionally append session identifier if active SSO tracing is tracked
	if claims.SessionID != "" {
		logoutMapClaims["sid"] = claims.SessionID
	}

	token := jwt.NewWithClaims(method, logoutMapClaims)
	token.Header["kid"] = kid
	token.Header["typ"] = "logout+jwt" // Explicit spec-compliant profile wrapper identifier

	return token.SignedString(privateKey)
}

// VerifyToken verifies a token issued by this server: signature, algorithm, key and every registered claim,
// including expiry.
func (s *JWTSigner) VerifyToken(tokenStr string) (map[string]any, error) {
	return s.verifyOwnToken(tokenStr, false)
}

// VerifyLogoutHint verifies an id_token_hint of this server for the end-session endpoint. It waives the time-based
// claims (exp, nbf, iat), because the user signs out long after the token was issued. The signature, the algorithm
// and the key are checked exactly as VerifyToken does, so a forged or foreign token is still refused, and the token
// must be an ID token by its "typ" header: access tokens (at+jwt) and logout tokens (logout+jwt), which this server
// signs with the same keys, are refused.
func (s *JWTSigner) VerifyLogoutHint(tokenStr string) (map[string]any, error) {
	return s.verifyOwnToken(tokenStr, true)
}

// verifyOwnToken decodes signatures and transforms third-party maps into clean Go primitives
// to satisfy your decoupled pure domain port definitions seamlessly.
func (s *JWTSigner) verifyOwnToken(tokenStr string, allowExpired bool) (map[string]any, error) {
	// 1. Unverified parse to safely extract issuer for keyring warm-up
	var unverifiedClaims jwt.MapClaims
	parser := jwt.NewParser()
	_, _, err := parser.ParseUnverified(tokenStr, &unverifiedClaims)
	if err == nil {
		if iss, ok := unverifiedClaims["iss"].(string); ok && iss != "" {
			iss = strings.TrimSuffix(iss, "/")
			tenantDomain := strings.TrimPrefix(iss, model.SchemeHttps+"://")
			tenantDomain = strings.TrimPrefix(tenantDomain, model.SchemeHttp+"://")

			// Keep keyring warm
			_, _ = s.getOrCreateKeyring(context.Background(), tenantDomain, iss)
		}
	}

	var mapClaims jwt.MapClaims
	parseOptions := []jwt.ParserOption{}
	if allowExpired {
		// Only the time-based claims (exp, nbf, iat) are waived; the signature, the algorithm and the key are still
		// verified by the key function below, and the token type is checked after parsing.
		parseOptions = append(parseOptions, jwt.WithoutClaimsValidation())
	}
	token, err := jwt.ParseWithClaims(tokenStr, &mapClaims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("missing kid in token header")
		}

		// Highly optimized O(1) concurrent read-lock check using flat global map!
		s.mu.RLock()
		cachedKey, exists := s.flatPublicKeys[kid]
		s.mu.RUnlock()

		if !exists {
			return nil, fmt.Errorf("key not found for kid: %s", kid)
		}

		// Perform signature family validation checks straight across the unboxed type fields
		switch k := cachedKey.(type) {
		case *rsa.PublicKey:
			if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			return k, nil
		case *ecdsa.PublicKey:
			if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			return k, nil
		case ed25519.PublicKey:
			if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			return k, nil
		default:
			return nil, fmt.Errorf("unsupported key type family format mapped inside cache")
		}
	}, parseOptions...)

	if err != nil || !token.Valid {
		return nil, fmt.Errorf("crypto: validation failure: %w", err)
	}
	if allowExpired {
		if typ, _ := token.Header["typ"].(string); typ != idTokenType {
			return nil, fmt.Errorf("crypto: the token is not an ID token (typ %q)", typ)
		}
	}

	// Implicitly maps jwt.MapClaims straight into map[string]any natively with zero overhead
	return mapClaims, nil
}

// ExtractUnverifiedMetadata inspects an inbound token string to extract its issuer and email claims safely.
func (s *JWTSigner) ExtractUnverifiedMetadata(tokenStr string) (string, string, error) {
	parser := jwt.NewParser()
	unverifiedToken, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return "", "", fmt.Errorf("crypto: structural unverified decoding failed: %w", err)
	}

	unverifiedClaims, ok := unverifiedToken.Claims.(jwt.MapClaims)
	if !ok {
		return "", "", errors.New("crypto: corrupt unverified token claims container layout")
	}

	issuer, _ := unverifiedClaims["iss"].(string)
	email, _ := unverifiedClaims["email"].(string)

	return issuer, email, nil
}

// ExtractUnverifiedRevocationMetadata inspects an inbound unverified token string to extract its unique JTI and client identity bindings.
func (s *JWTSigner) ExtractUnverifiedRevocationMetadata(tokenStr string) (string, string, error) {
	parser := jwt.NewParser()
	unverifiedToken, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return "", "", fmt.Errorf("crypto: structural unverified decoding failed: %w", err)
	}

	unverifiedClaims, ok := unverifiedToken.Claims.(jwt.MapClaims)
	if !ok {
		return "", "", errors.New("crypto: corrupt unverified token claims container layout")
	}

	tokenID, _ := unverifiedClaims["jti"].(string)

	// Read standard OAuth2 client mapping handles natively
	clientID, _ := unverifiedClaims["client_id"].(string)
	if clientID == "" {
		clientID, _ = unverifiedClaims["azp"].(string)
	}

	return tokenID, clientID, nil
}
