package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/pkg/masterkey"

	"github.com/alexedwards/argon2id"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type tenantKeyring struct {
	ActiveKids map[model.SignatureAlgorithm]string
	Keys       map[string]any
	JWKS       []map[string]any
}

type Storage interface {
	port.CryptoStorage
	ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error)
	ResolveTenantByUUID(ctx context.Context, tenantID uuid.UUID) (*model.Tenant, error)
}

type JWTSigner struct {
	mu             sync.RWMutex
	keyrings       map[string]*tenantKeyring
	flatPublicKeys map[string]any // OPTIMIZED: High-performance O(1) global verification lookup table
	storage        Storage
	clock          port.Clock
	httpClient     *http.Client
	masterKey      []byte
	// previousMasterKey is the key SPREZZ_MASTER_KEY replaces, set while the data encryption keys are being wrapped with
	// the new one. It only opens wrapped keys: nothing is ever wrapped with it. Nil when there is none.
	previousMasterKey []byte
	previousWarned    sync.Once
	adminDomain       string
	appEnv            string

	// dummyHash is made once, with the parameters of HashCredential, the first time it is needed.
	dummyOnce sync.Once
	dummyHash string

	// hashSlots bounds how many Argon2id computations run at once. Each takes 64 MiB, so unbounded parallelism is a way to
	// exhaust the memory of the node. The bound is per node: it protects this node's own memory.
	hashSlots chan struct{}
	hashWait  time.Duration
}

type JWKSEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Crv string `json:"crv,omitempty"`
}

type JWKSCluster struct {
	Keys []JWKSEntry `json:"keys"`
}

// Ensure JWTSigner strictly satisfies port.Crypto at compile time.
var _ port.Crypto = (*JWTSigner)(nil)

// Option changes how NewJWTSigner builds the signer.
type Option func(*JWTSigner) error

// WithPreviousMasterKey gives the signer the key that SPREZZ_MASTER_KEY replaces (SPREZZ_MASTER_KEY_PREVIOUS), in the
// same format. A wrapped data encryption key that the master key does not open is tried with it, so nodes that run the
// new key and nodes that run the old one can share a database while the keys are wrapped again. An empty value means
// there is no previous key.
func WithPreviousMasterKey(value string) Option {
	return func(s *JWTSigner) error {
		previous, err := masterkey.ParsePrevious(value, s.masterKey)
		if err != nil {
			return err
		}
		s.previousMasterKey = previous
		return nil
	}
}

func NewJWTSigner(storage Storage, cl port.Clock, httpClient *http.Client, masterKey string, adminDomain string, appEnv string, opts ...Option) (*JWTSigner, error) {
	// The master key is a 32-byte AES-256 key that names its encoding with a prefix (hex: or base64:). The same check
	// runs when the configuration is loaded, so a bad key is refused before anything else starts.
	decodedBytes, err := masterkey.Parse(masterKey)
	if err != nil {
		return nil, err
	}
	if adminDomain == "" {
		return nil, errors.New("crypto_init: admin_tenant_domain must be explicitly provided")
	}

	signer := &JWTSigner{
		hashSlots:      make(chan struct{}, DefaultHashConcurrency()),
		hashWait:       DefaultHashWait,
		keyrings:       make(map[string]*tenantKeyring),
		flatPublicKeys: make(map[string]any),
		storage:        storage,
		clock:          cl,
		httpClient:     httpClient,
		masterKey:      decodedBytes,
		adminDomain:    adminDomain,
		appEnv:         appEnv,
	}
	for _, opt := range opts {
		if err := opt(signer); err != nil {
			return nil, err
		}
	}
	return signer, nil
}

// --- Cryptographic Envelope Utilities ---

func (s *JWTSigner) encrypt(plaintext, key []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create cipher block: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("initialize gcm: %w", err)
	}

	// Generate a high-entropy cryptographically secure random 12-byte nonce
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate random nonce: %w", err)
	}

	// Seal appends the ciphertext directly to the nonce slice space
	return aesgcm.Seal(nil, nonce, plaintext, nil), nonce, nil
}

func (s *JWTSigner) decrypt(ciphertext, key, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher block: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize gcm: %w", err)
	}

	return aesgcm.Open(nil, nonce, ciphertext, nil)
}

func (s *JWTSigner) encryptDEK(plainDEK []byte) ([]byte, []byte, error) {
	// Reuses the optimized raw byte encryption utility using your configured masterKey string bytes
	return s.encrypt(plainDEK, s.masterKey)
}

// unwrapDEK opens a wrapped data encryption key with the master key and, when that fails and there is a previous key,
// with the previous one. AES-GCM authenticates, so a wrong key is always refused and never gives a wrong answer. It says
// whether the previous key was the one that opened it, which is what a key still to be wrapped again looks like.
func (s *JWTSigner) unwrapDEK(encDEK, nonce []byte) (key []byte, wrappedWithPrevious bool, err error) {
	key, err = s.decrypt(encDEK, s.masterKey, nonce)
	if err == nil {
		return key, false, nil
	}
	if s.previousMasterKey == nil {
		return nil, false, err
	}
	if key, prevErr := s.decrypt(encDEK, s.previousMasterKey, nonce); prevErr == nil {
		return key, true, nil
	}
	return nil, false, err
}

// decryptDEK is unwrapDEK for the signer's own use. It says once, per process, that a key was opened with the previous
// master key: the rekey command has to run, and then SPREZZ_MASTER_KEY_PREVIOUS has to go.
func (s *JWTSigner) decryptDEK(encDEK, nonce []byte) ([]byte, error) {
	key, previous, err := s.unwrapDEK(encDEK, nonce)
	if previous {
		s.previousWarned.Do(func() {
			slog.Warn("a data encryption key was opened with SPREZZ_MASTER_KEY_PREVIOUS: run the rekey command to wrap every key with SPREZZ_MASTER_KEY, then remove SPREZZ_MASTER_KEY_PREVIOUS")
		})
	}
	return key, err
}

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

// ============================================================================
// SIGNING HOT-PATHS
// ============================================================================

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

// p256CoordinateSize is the length in bytes of a coordinate of a P-256 point.
const p256CoordinateSize = 32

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

// ============================================================================
// VERIFICATION HOT-PATHS (FULLY OPTIMIZED)
// ============================================================================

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

// ============================================================================
// SYSTEM KEYRINGS & RECOVERY HANDLERS
// ============================================================================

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

// maxTenantsStagedPerRun bounds the work of one maintenance run: creating the keys of a tenant takes a few hundred
// milliseconds, so a server that was not maintained for long catches up over a few runs instead of one very long one.
const maxTenantsStagedPerRun = 100

// MaintainKeys keeps the signing keys of every tenant moving. It stages the next keys of the tenants whose signing keys
// reached the rotation interval of age, starts signing with the staged keys whose lead time has passed, retires the keys
// demoted longer than the retention ago and brings this node's keyrings in line with storage. Nodes may run it at the
// same time: storage lets one of them stage and one of them activate, and the others find the work done.
func (s *JWTSigner) MaintainKeys(ctx context.Context, policy port.KeyPolicy) (port.KeyMaintenance, error) {
	var done port.KeyMaintenance
	now := s.clock.Now()
	var errs []error

	staged, err := s.stageNextKeys(ctx, now, policy)
	done.Staged = staged
	if err != nil {
		errs = append(errs, err)
	}
	if done.Activated, err = s.storage.ActivateSigningKeys(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("activate keys: %w", err))
	}
	if done.Retired, err = s.storage.RetireSigningKeys(ctx, now.Add(-policy.Retention)); err != nil {
		errs = append(errs, fmt.Errorf("retire keys: %w", err))
	}
	if err := s.refreshKeyrings(ctx); err != nil {
		errs = append(errs, err)
	}
	return done, errors.Join(errs...)
}

// stageNextKeys creates and publishes the next keys of the tenants that are due. A tenant that fails does not hold up the
// others: the failures are returned together.
func (s *JWTSigner) stageNextKeys(ctx context.Context, now time.Time, policy port.KeyPolicy) (int, error) {
	due, err := s.storage.TenantsDueForNextKeys(ctx, now.Add(-policy.RotationInterval), maxTenantsStagedPerRun)
	if err != nil {
		return 0, fmt.Errorf("stage keys: %w", err)
	}
	var errs []error
	staged := 0
	for _, tenantID := range due {
		if err := ctx.Err(); err != nil {
			return staged, errors.Join(append(errs, err)...)
		}
		ok, err := s.stageTenantKeys(ctx, tenantID, now.Add(policy.LeadTime))
		if err != nil {
			errs = append(errs, fmt.Errorf("stage keys of tenant %s: %w", tenantID, err))
			continue
		}
		if ok {
			staged++
		}
	}
	return staged, errors.Join(errs...)
}

// stageTenantKeys creates the next key of every supported algorithm for a tenant and stores them as staged keys that start
// signing at activatesAt. It reports false when another node staged first.
func (s *JWTSigner) stageTenantKeys(ctx context.Context, tenantID uuid.UUID, activatesAt time.Time) (bool, error) {
	tenantModel, err := s.storage.ResolveTenantByUUID(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("resolve tenant: %w", err)
	}
	dek, err := s.tenantDEK(ctx, tenantID)
	if err != nil {
		return false, err
	}
	records, err := s.stagedKeys(tenantModel.Domain, dek, activatesAt)
	if err != nil {
		return false, err
	}
	if err := s.storage.StageSigningKeys(ctx, tenantID, records); err != nil {
		// Another node staged first, or the DEK was replaced after it was read, so the keys just made are sealed with a key
		// that is gone and storage refused them. The tenant is still due: the next run makes them again.
		if errors.Is(err, port.ErrSigningKeyConflict) || errors.Is(err, port.ErrDEKChanged) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// stagedKeys creates the next key of every supported algorithm for a tenant, as the records of staged keys: published,
// not signing, and signing from activatesAt.
func (s *JWTSigner) stagedKeys(issuer string, dek tenantKey, activatesAt time.Time) ([]model.SigningKey, error) {
	fresh, err := s.generateKeySet(issuer, dek)
	if err != nil {
		return nil, err
	}
	for i := range fresh.records {
		fresh.records[i].IsActiveSigning = false
		fresh.records[i].ActivatesAt = activatesAt
	}
	return fresh.records, nil
}

// refreshKeyrings brings the keyring of every tenant this node has loaded in line with storage: a staged key that became
// active starts signing, a staged key is published, and a retired or demoted key leaves memory, its private key too.
func (s *JWTSigner) refreshKeyrings(ctx context.Context) error {
	s.mu.RLock()
	domains := make([]string, 0, len(s.keyrings))
	for domain := range s.keyrings {
		domains = append(domains, domain)
	}
	s.mu.RUnlock()

	var errs []error
	for _, domain := range domains {
		if err := s.refreshKeyring(ctx, domain); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// refreshKeyring brings the keyring of one tenant in line with storage. The data encryption key and the keys are read
// one after the other, so a replacement of the DEK in between shows as keys that the DEK in hand cannot open: reading
// both again, once, is what makes the replacement invisible.
func (s *JWTSigner) refreshKeyring(ctx context.Context, domain string) error {
	err := s.refreshKeyringOnce(ctx, domain)
	if errors.Is(err, errDecryptKey) {
		err = s.refreshKeyringOnce(ctx, domain)
	}
	return err
}

func (s *JWTSigner) refreshKeyringOnce(ctx context.Context, domain string) error {
	tenantModel, err := s.storage.ResolveTenantByDomain(ctx, domain)
	if err != nil {
		return fmt.Errorf("refresh keys: resolve tenant %s: %w", domain, err)
	}
	active, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return fmt.Errorf("refresh keys: load the signing keys of %s: %w", domain, err)
	}
	verification, err := s.storage.GetActiveVerificationKeys(ctx, tenantModel.ID)
	if err != nil {
		return fmt.Errorf("refresh keys: load the verification keys of %s: %w", domain, err)
	}
	if s.keyringMatches(domain, active, verification) {
		return nil
	}
	dek, err := s.tenantDEK(ctx, tenantModel.ID)
	if err != nil {
		return err
	}
	built, publics, err := s.assembleKeyring(dek.key, active, verification)
	if err != nil {
		return fmt.Errorf("refresh keys of %s: %w", domain, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	keyring, ok := s.keyrings[domain]
	if !ok {
		return nil
	}
	for _, jwk := range keyring.JWKS {
		if kid, _ := jwk["kid"].(string); kid != "" {
			if _, kept := publics[kid]; !kept {
				delete(s.flatPublicKeys, kid)
			}
		}
	}
	// The keyring keeps its identity: signers hold the pointer.
	keyring.ActiveKids, keyring.Keys, keyring.JWKS = built.ActiveKids, built.Keys, built.JWKS
	for kid, public := range publics {
		s.flatPublicKeys[kid] = public
	}
	return nil
}

// keyringMatches reports whether the cached keyring of a tenant holds exactly what storage says: the same keys that sign
// and the same published keys. Nothing is decrypted or parsed when it does.
func (s *JWTSigner) keyringMatches(domain string, active, verification []model.SigningKey) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keyring, ok := s.keyrings[domain]
	if !ok {
		return true
	}
	if len(keyring.ActiveKids) != len(active) {
		return false
	}
	want := map[string]struct{}{}
	for _, k := range active {
		if keyring.ActiveKids[model.SignatureAlgorithm(k.Algorithm)] != k.Kid {
			return false
		}
		want[k.Kid] = struct{}{}
	}
	for _, k := range verification {
		want[k.Kid] = struct{}{}
	}
	have := map[string]struct{}{}
	for _, jwk := range keyring.JWKS {
		if kid, _ := jwk["kid"].(string); kid != "" {
			have[kid] = struct{}{}
		}
	}
	if len(want) != len(have) {
		return false
	}
	for kid := range want {
		if _, ok := have[kid]; !ok {
			return false
		}
	}
	return true
}

// tenantKey is the unwrapped data encryption key (DEK) of a tenant with the nonce of the wrapped key it came from. The
// nonce names that wrapped key: it is new every time the key is wrapped, and the keys sealed with the DEK carry it
// (model.SigningKey.SealedUnder), so that storage refuses keys sealed with a DEK that was replaced in the meantime.
type tenantKey struct {
	key   []byte
	nonce []byte
}

// errDecryptKey is returned when the private key of a stored signing key cannot be opened with the DEK in hand. When the
// DEK was replaced between reading it and reading the keys, reading both again helps.
var errDecryptKey = errors.New("decrypt private key")

// tenantDEK returns the unwrapped data encryption key of a tenant, which must exist already.
func (s *JWTSigner) tenantDEK(ctx context.Context, tenantID uuid.UUID) (tenantKey, error) {
	encDEK, nonceDEK, err := s.storage.GetTenantDEK(ctx, tenantID)
	if err != nil {
		return tenantKey{}, fmt.Errorf("get tenant DEK: %w", err)
	}
	rawDEK, err := s.decryptDEK(encDEK, nonceDEK)
	if err != nil {
		return tenantKey{}, fmt.Errorf("decrypt tenant DEK: %w", err)
	}
	return tenantKey{key: rawDEK, nonce: nonceDEK}, nil
}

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
// issuer and the clock, the private keys are sealed with the tenant's DEK and the public parts are built as JWKs. It
// is what both a tenant's first keys and every rotation use.
func (s *JWTSigner) generateKeySet(issuer string, dek tenantKey) (keySet, error) {
	return s.generateKeysFor(issuer, model.SupportedSignatureAlgorithms(), dek)
}

// generateKeysFor creates a key of each of the given algorithms, sealed with the tenant's DEK.
func (s *JWTSigner) generateKeysFor(issuer string, algs []model.SignatureAlgorithm, dek tenantKey) (keySet, error) {
	suffix := fmt.Sprintf("-%d", s.clock.Now().UnixNano())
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

// getOrCreateKeyring returns the keyring of a tenant, from memory or from storage, and creates the keys of a tenant
// that has none. When the data encryption key is replaced while it runs, by the rekey command, it reads the key again
// and starts over, once.
func (s *JWTSigner) getOrCreateKeyring(ctx context.Context, tenant string, issuer string) (*tenantKeyring, error) {
	keyring, err := s.loadOrCreateKeyring(ctx, tenant, issuer)
	if errors.Is(err, port.ErrDEKChanged) || errors.Is(err, errDecryptKey) {
		return s.loadOrCreateKeyring(ctx, tenant, issuer)
	}
	return keyring, err
}

func (s *JWTSigner) loadOrCreateKeyring(ctx context.Context, tenant string, issuer string) (*tenantKeyring, error) {
	// 1. Read Lock: Fast check if this node already has the keys warm in memory
	s.mu.RLock()
	keyring, ok := s.keyrings[tenant]
	s.mu.RUnlock()
	if ok {
		return keyring, nil
	}

	// 2. Unlocked I/O: Resolve tenant details from the shared relational cluster store
	tenantModel, err := s.storage.ResolveTenantByDomain(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("crypto: resolve tenant domain failed: %w", err)
	}

	// Resolve or seed the shared data encryption key (DEK) inside the DB cluster
	dek, err := s.resolveOrCreateDEK(ctx, tenantModel)
	if err != nil {
		return nil, err
	}

	// 3. Cluster Sync Check: Query the shared DB to see if another cluster node already made keys
	activeKeys, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return nil, fmt.Errorf("crypto: active signing keys fetch failed: %w", err)
	}

	// CLUSTER GUARD: If keys exist in DB, load them natively instead of generating new ones on the fly!
	if len(activeKeys) > 0 {
		activeKeys, err = s.completeKeys(ctx, issuer, tenantModel, dek, activeKeys)
		if err != nil {
			return nil, err
		}
		return s.loadKeyringFromDB(ctx, tenant, tenantModel, dek.key, activeKeys)
	}

	// 4. Fallback Bootstrap: Only execute generation if the DB cluster is completely fresh (Zero keys exist)
	keyring, err = s.bootstrapKeyring(ctx, tenant, issuer, tenantModel, dek)
	if errors.Is(err, port.ErrSigningKeyConflict) {
		// Another node created the keys of this tenant between our check and our insert: its keys are the ones in storage
		// now, so use them and drop ours.
		return s.loadStoredKeyring(ctx, tenant, tenantModel, dek.key)
	}
	return keyring, err
}

// completeKeys gives a tenant the keys of the algorithms it lacks. A tenant created before an algorithm was supported
// has no key of it, and a profile that asks for it would fail at signing until the next rotation. The missing keys are
// created when the keyring loads, and stored all together or not at all. When another node stored a key of the
// algorithm first, storage refuses ours and the keys in storage are the ones to use.
func (s *JWTSigner) completeKeys(ctx context.Context, issuer string, tenantModel *model.Tenant, dek tenantKey, active []model.SigningKey) ([]model.SigningKey, error) {
	missing := missingAlgorithms(active)
	if len(missing) == 0 {
		return active, nil
	}
	fresh, err := s.generateKeysFor(issuer, missing, dek)
	if err != nil {
		return nil, fmt.Errorf("crypto: could not create the missing %v signing keys: %w", missing, err)
	}
	if err := s.storage.InsertSigningKeys(ctx, tenantModel.ID, fresh.records); err != nil && !errors.Is(err, port.ErrSigningKeyConflict) {
		return nil, fmt.Errorf("crypto: could not store the missing %v signing keys: %w", missing, err)
	}
	reloaded, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return nil, fmt.Errorf("crypto: active signing keys fetch failed: %w", err)
	}
	return reloaded, nil
}

// missingAlgorithms returns the supported algorithms that none of the active keys is a key of.
func missingAlgorithms(active []model.SigningKey) []model.SignatureAlgorithm {
	have := make(map[string]bool, len(active))
	for _, k := range active {
		have[k.Algorithm] = true
	}
	var missing []model.SignatureAlgorithm
	for _, alg := range model.SupportedSignatureAlgorithms() {
		if !have[string(alg)] {
			missing = append(missing, alg)
		}
	}
	return missing
}

// loadStoredKeyring builds the keyring of a tenant from the keys in storage.
func (s *JWTSigner) loadStoredKeyring(ctx context.Context, tenant string, tenantModel *model.Tenant, rawDEK []byte) (*tenantKeyring, error) {
	activeKeys, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return nil, fmt.Errorf("crypto: active signing keys fetch failed: %w", err)
	}
	if len(activeKeys) == 0 {
		return nil, errors.New("crypto: the keys of the tenant were created by another node but cannot be read")
	}
	return s.loadKeyringFromDB(ctx, tenant, tenantModel, rawDEK, activeKeys)
}

func (s *JWTSigner) resolveOrCreateDEK(ctx context.Context, tenantModel *model.Tenant) (tenantKey, error) {
	encDEK, nonceDEK, err := s.storage.GetTenantDEK(ctx, tenantModel.ID)
	if err == nil && len(encDEK) > 0 {
		rawDEK, err := s.decryptDEK(encDEK, nonceDEK)
		if err != nil {
			return tenantKey{}, err
		}
		return tenantKey{key: rawDEK, nonce: nonceDEK}, nil
	}

	rawDEK := make([]byte, 32)
	if _, err := rand.Read(rawDEK); err != nil {
		return tenantKey{}, fmt.Errorf("generate random DEK: %w", err)
	}
	encryptedDEK, nonce, err := s.encryptDEK(rawDEK)
	if err != nil {
		return tenantKey{}, fmt.Errorf("encrypt tenant DEK: %w", err)
	}
	if err := s.storage.InsertTenantDEK(ctx, tenantModel.ID, encryptedDEK, nonce); err != nil {
		if errors.Is(err, port.ErrTenantDEKExists) {
			// Another node stored a key first. The signing keys in storage are wrapped with that one, not ours.
			return s.tenantDEK(ctx, tenantModel.ID)
		}
		return tenantKey{}, fmt.Errorf("insert tenant DEK: %w", err)
	}
	return tenantKey{key: rawDEK, nonce: nonce}, nil
}

func (s *JWTSigner) bootstrapKeyring(ctx context.Context, tenant, issuer string, tenantModel *model.Tenant, dek tenantKey) (*tenantKeyring, error) {
	// 1. FAST MEMORY CHECK: Check if another thread already bootstrapped this tenant
	s.mu.RLock()
	existing, exists := s.keyrings[tenant]
	s.mu.RUnlock()
	if exists {
		return existing, nil
	}

	// 2. UNLOCKED CRYPTO OPERATIONS: Generate keys without blocking other application threads
	fresh, err := s.generateKeySet(issuer, dek)
	if err != nil {
		return nil, fmt.Errorf("generate tenant keys: %w", err)
	}
	// All of the keys or none. When another node stored the keys of this tenant first, storage refuses ours with
	// ErrSigningKeyConflict and the caller uses the stored ones.
	if err := s.storage.InsertSigningKeys(ctx, tenantModel.ID, fresh.records); err != nil {
		return nil, err
	}

	// 3. CHRONOLOGICAL LOCKING: Lock quickly at the end to save to cache map
	s.mu.Lock()
	defer s.mu.Unlock()
	// Double check memory safety after acquiring write lock
	if existing, exists := s.keyrings[tenant]; exists {
		return existing, nil
	}
	newKeyring := &tenantKeyring{
		ActiveKids: map[model.SignatureAlgorithm]string{},
		Keys:       map[string]any{},
		JWKS:       fresh.jwks(),
	}
	for _, k := range fresh.keys {
		newKeyring.ActiveKids[k.alg] = k.kid
		newKeyring.Keys[k.kid] = k.private
		s.flatPublicKeys[k.kid] = k.public
	}
	s.keyrings[tenant] = newKeyring
	return newKeyring, nil
}

func (s *JWTSigner) loadKeyringFromDB(ctx context.Context, tenant string, tenantModel *model.Tenant, rawDEK []byte, activeKeys []model.SigningKey) (*tenantKeyring, error) {
	verKeys, err := s.storage.GetActiveVerificationKeys(ctx, tenantModel.ID)
	if err != nil {
		verKeys = nil // the keys that sign are enough to serve; the older ones are added by the next refresh
	}
	newKeyring, publics, err := s.assembleKeyring(rawDEK, activeKeys, verKeys)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, exists := s.keyrings[tenant]; exists {
		return existing, nil
	}
	s.keyrings[tenant] = newKeyring
	for kid, public := range publics {
		s.flatPublicKeys[kid] = public
	}
	return newKeyring, nil
}

// assembleKeyring builds the contents of a tenant's keyring from what storage holds: the private keys of the keys that
// sign are unwrapped and parsed, and the published key set is every key that verifies, the staged ones included. It also
// returns the public key of every published key by its ID, for the verification cache.
func (s *JWTSigner) assembleKeyring(rawDEK []byte, active, verification []model.SigningKey) (*tenantKeyring, map[string]any, error) {
	keyring := &tenantKeyring{ActiveKids: map[model.SignatureAlgorithm]string{}, Keys: map[string]any{}}
	publics := map[string]any{}
	var jwks []map[string]any

	for i := range active {
		k := active[i]
		priv, err := s.unsealKey(k, rawDEK)
		if err != nil {
			return nil, nil, err
		}
		keyring.Keys[k.Kid] = priv
		keyring.ActiveKids[model.SignatureAlgorithm(k.Algorithm)] = k.Kid
		if pub := publicKeyOf(priv); pub != nil {
			publics[k.Kid] = pub
		}
		jwks = append(jwks, k.PublicJWK)
	}
	jwks = mergeVerificationKeys(jwks, verification)
	for i := range verification {
		vk := verification[i]
		if _, known := publics[vk.Kid]; known {
			continue
		}
		if pub, err := s.FindPublicKeyInJWKS(jwks, vk.Kid); err == nil {
			publics[vk.Kid] = pub
		}
	}
	keyring.JWKS = jwks
	return keyring, publics, nil
}

// unsealKey unwraps and parses the private key of a stored key.
func (s *JWTSigner) unsealKey(k model.SigningKey, rawDEK []byte) (any, error) {
	decrypted, err := s.decrypt(k.RawEncryptedPrivateKey, rawDEK, k.CryptoNonce)
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", errDecryptKey, k.Kid, err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(decrypted)
	if err != nil {
		return nil, fmt.Errorf("parse decrypted private key: %w", err)
	}
	return parsed, nil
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

// DefaultHashWait is how long a request waits for a free slot to hash a password before it is told the server is busy.
const DefaultHashWait = 2 * time.Second

// DefaultHashConcurrency is how many password hashes run at once when nothing is configured: one per CPU, and at least
// two, so a single slow request never blocks every other.
func DefaultHashConcurrency() int {
	return max(2, runtime.NumCPU())
}

// WithHashLimit sets how many password hashes may run at once (each takes 64 MiB) and how long a request waits for one.
// Call it before the signer serves requests.
func (s *JWTSigner) WithHashLimit(concurrent int, wait time.Duration) *JWTSigner {
	if concurrent < 1 {
		concurrent = DefaultHashConcurrency()
	}
	if wait <= 0 {
		wait = DefaultHashWait
	}
	s.hashSlots, s.hashWait = make(chan struct{}, concurrent), wait
	return s
}

// acquireHashSlot waits for room to run one hash. It reports false when none came free in time: the server is busy, and
// piling more work on it would only make every request slower.
func (s *JWTSigner) acquireHashSlot() bool {
	timer := time.NewTimer(s.hashWait)
	defer timer.Stop()
	select {
	case s.hashSlots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (s *JWTSigner) releaseHashSlot() { <-s.hashSlots }

// HashCredential wraps the secure cryptographic hashing algorithm
// Overrode library defaults to strictly enforce §3.3 spec compliance (t=3, m=65536, p=2). It returns port.ErrBusy when
// the node is already hashing as much as it allows.
func (s *JWTSigner) HashCredential(secret string) (string, error) {
	if !s.acquireHashSlot() {
		return "", port.ErrBusy
	}
	defer s.releaseHashSlot()

	customParams := &argon2id.Params{
		Memory:      65536, // 64MB memory profile requirement
		Iterations:  3,     // t=3 iterations execution threshold
		Parallelism: 2,     // p=2 concurrent execution threads
		SaltLength:  16,    // 16-byte cryptographically secure entropy salt
		KeyLength:   32,    // 32-byte final output hash length
	}

	hash, err := argon2id.CreateHash(secret, customParams)
	if err != nil {
		return "", fmt.Errorf("crypto: argon2id computation failed: %w", err)
	}
	return hash, nil
}

// CompareCredential validates incoming client request string metrics. It returns port.ErrBusy, and no verdict, when the
// node is already hashing as much as it allows.
func (s *JWTSigner) CompareCredential(hashedSecret, plainSecret string) (bool, error) {
	if !s.acquireHashSlot() {
		return false, port.ErrBusy
	}
	defer s.releaseHashSlot()
	return argon2id.ComparePasswordAndHash(plainSecret, hashedSecret)
}

// fallbackDummyHash is only used when a hash cannot be made (the system random source failed). It is a valid Argon2id
// hash with the parameters of HashCredential, so the comparison still costs the same.
const fallbackDummyHash = "$argon2id$v=19$m=65536,t=3,p=2$NDg4bVUzcmM2M1NxM2I0Yg$d2U4M3I2M3FzYTQ4OG11M3JjNjNzcTNidDRi"

// CompareAgainstDummy performs the work of CompareCredential against a hash that matches nothing. The hash is made with
// the same parameters as every real one, so a refusal that did not reach a stored hash costs the same as one that did.
func (s *JWTSigner) CompareAgainstDummy(plainSecret string) {
	s.dummyOnce.Do(func() {
		hash, err := s.HashCredential("dummy-credential-that-matches-nothing")
		if err != nil {
			hash = fallbackDummyHash
		}
		s.dummyHash = hash
	})
	// When the node is busy the wait for a slot has already made this refusal slow, and more work would only add to the
	// load: the comparison is skipped.
	if !s.acquireHashSlot() {
		return
	}
	defer s.releaseHashSlot()
	_, _ = argon2id.ComparePasswordAndHash(plainSecret, s.dummyHash)
}
