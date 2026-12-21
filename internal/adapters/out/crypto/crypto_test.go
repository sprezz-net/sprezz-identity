package crypto

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJWTSigner_SignAccessToken_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	tenantID := uuid.New()
	claims := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-123",
			Issuer:    "https://auth.example.com",
			TenantID:  tenantID,
			Subject:   "user-sub",
			ClientID:  "client-id",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
		Scopes: []string{"openid", "profile"},
	}

	tokenStr, err := signer.SignAccessToken(ctx, claims, model.AlgRS256)
	if err != nil {
		t.Fatalf("unexpected error signing access token: %v", err)
	}

	if tokenStr == "" {
		t.Fatal("expected non-empty signed token string")
	}

	// Verify JWT parsing using the generated public key in JWKS
	jwkSet, err := signer.JWKSForTenant(ctx, "auth.example.com", "https")
	if err != nil {
		t.Fatalf("failed to retrieve JWKS: %v", err)
	}
	if len(jwkSet) == 0 {
		t.Fatal("expected JWKS to contain at least one key")
	}

	// Parse unverified to extract kid
	parser := jwt.NewParser()
	unverifiedToken, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("failed to parse token unverified: %v", err)
	}
	kid, ok := unverifiedToken.Header["kid"].(string)
	if !ok || kid == "" {
		t.Fatal("token missing kid header")
	}

	// Verify key matching
	matched := false
	for _, key := range jwkSet {
		if key["kid"] == kid {
			matched = true
			break
		}
	}
	if !matched {
		t.Errorf("token kid %q not found in JWKS", kid)
	}

	// Verify the parsed claims contain 'tid'
	claimsVerified, err := signer.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("failed to verify RS256 token: %v", err)
	}
	if claimsVerified["tid"] != tenantID.String() {
		t.Errorf("expected tid %q, got %v", tenantID.String(), claimsVerified["tid"])
	}
}

func TestJWTSigner_SignAccessToken_ES256_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	tenantID := uuid.New()
	claims := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-es256-123",
			Issuer:    "https://auth.example.com",
			TenantID:  tenantID,
			Subject:   "user-sub",
			ClientID:  "client-id",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
		Scopes: []string{"openid", "profile"},
	}

	tokenStr, err := signer.SignAccessToken(ctx, claims, model.AlgES256)
	if err != nil {
		t.Fatalf("unexpected error signing access token ES256: %v", err)
	}

	if tokenStr == "" {
		t.Fatal("expected non-empty signed token string")
	}

	claimsVerified, err := signer.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("unexpected verification error: %v", err)
	}

	if claimsVerified["sub"] != "user-sub" {
		t.Errorf("expected sub 'user-sub', got %v", claimsVerified["sub"])
	}

	if claimsVerified["tid"] != tenantID.String() {
		t.Errorf("expected tid %q, got %v", tenantID.String(), claimsVerified["tid"])
	}
}

func TestJWTSigner_SignAccessToken_UnsupportedAlg(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	claims := model.TokenClaims{}

	_, err := signer.SignAccessToken(ctx, claims, "HS256")
	if err == nil {
		t.Fatal("expected error for unsupported algorithm, got nil")
	}
}

func TestJWTSigner_SignIDToken_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	tenantID := uuid.New()
	claims := model.OIDCTokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "id-token-123",
			Issuer:    "https://auth.example.com",
			Subject:   "user-sub",
			ClientID:  "client-id",
			TenantID:  tenantID,
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
		Audience: "client-id",
		AuthTime: time.Now().UTC().Unix(),
		Nonce:    "nonce-value",
	}

	tokenStr, err := signer.SignIDToken(ctx, claims, []string{"openid"}, model.AlgRS256)
	if err != nil {
		t.Fatalf("unexpected error signing ID token: %v", err)
	}

	if tokenStr == "" {
		t.Fatal("expected non-empty signed token string")
	}

	claimsVerified, err := signer.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("failed to verify RS256 ID token: %v", err)
	}
	if claimsVerified["tid"] != tenantID.String() {
		t.Errorf("expected tid %q, got %v", tenantID.String(), claimsVerified["tid"])
	}
}

func TestJWTSigner_SignIDToken_ES256_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	tenantID := uuid.New()
	claims := model.OIDCTokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "id-token-es256",
			Issuer:    "https://auth.example.com",
			Subject:   "user-sub-es",
			ClientID:  "client-id",
			TenantID:  tenantID,
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
		Audience: "client-id",
		AuthTime: time.Now().UTC().Unix(),
		Nonce:    "nonce-value",
	}

	tokenStr, err := signer.SignIDToken(ctx, claims, []string{"openid"}, model.AlgES256)
	if err != nil {
		t.Fatalf("unexpected error signing ID token ES256: %v", err)
	}

	claimsVerified, err := signer.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("failed to verify ES256 ID Token: %v", err)
	}

	if claimsVerified["sub"] != "user-sub-es" {
		t.Errorf("expected sub 'user-sub-es', got %v", claimsVerified["sub"])
	}

	if claimsVerified["tid"] != tenantID.String() {
		t.Errorf("expected tid %q, got %v", tenantID.String(), claimsVerified["tid"])
	}
}

func TestJWTSigner_SignIDToken_UnsupportedAlg(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	claims := model.OIDCTokenClaims{}

	_, err := signer.SignIDToken(ctx, claims, []string{"openid"}, "HS256")
	if err == nil {
		t.Fatal("expected error for unsupported algorithm, got nil")
	}
}

func TestJWTSigner_MarshalJWKSet(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	domain := "test-tenant.com"
	scheme := "https"
	jsonStr, err := signer.MarshalJWKSet(ctx, domain, scheme)
	if err != nil {
		t.Fatalf("unexpected error marshaling JWK set: %v", err)
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(jsonStr), &payload); err != nil {
		t.Fatalf("failed to unmarshal JSON JWKS payload: %v", err)
	}

	keys, ok := payload["keys"].([]any)
	if !ok || len(keys) != 2 {
		t.Fatalf("expected 2 keys in JWKS (RSA + ECDSA), got %v", len(keys))
	}

	keyObj1, ok1 := keys[0].(map[string]any)
	keyObj2, ok2 := keys[1].(map[string]any)
	if !ok1 || !ok2 {
		t.Fatalf("JWK is not a JSON object")
	}

	kty1 := keyObj1["kty"]
	kty2 := keyObj2["kty"]
	if (kty1 == "RSA" && kty2 == "EC") || (kty1 == "EC" && kty2 == "RSA") {
		// Valid combination of generated keys
	} else {
		t.Errorf("unexpected key combination: %v, %v", kty1, kty2)
	}
}

func TestJWTSigner_SignLogoutToken_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	claims := model.LogoutTokenClaims{
		TokenID:  "logout-token-123",
		Issuer:   "https://auth.example.com",
		Subject:  "user-sub",
		Audience: "client-id",
		IssuedAt: time.Now().UTC().Unix(),
	}

	tokenStr, err := signer.SignLogoutToken(ctx, claims, model.AlgRS256)
	if err != nil {
		t.Fatalf("unexpected error signing logout token: %v", err)
	}

	if tokenStr == "" {
		t.Fatal("expected non-empty signed logout token string")
	}
}

func TestJWTSigner_SignLogoutToken_ES256_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	claims := model.LogoutTokenClaims{
		TokenID:  "logout-token-es",
		Issuer:   "https://auth.example.com",
		Subject:  "user-sub-es",
		Audience: "client-id",
		IssuedAt: time.Now().UTC().Unix(),
	}

	tokenStr, err := signer.SignLogoutToken(ctx, claims, model.AlgES256)
	if err != nil {
		t.Fatalf("unexpected error signing logout token ES256: %v", err)
	}

	claimsVerified, err := signer.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("failed to verify ES256 logout token: %v", err)
	}

	if claimsVerified["sub"] != "user-sub-es" {
		t.Errorf("expected sub 'user-sub-es', got %v", claimsVerified["sub"])
	}
}

func TestJWTSigner_SignLogoutToken_UnsupportedAlg(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	claims := model.LogoutTokenClaims{}

	_, err := signer.SignLogoutToken(ctx, claims, "HS256")
	if err == nil {
		t.Fatal("expected error for unsupported algorithm, got nil")
	}
}

func TestJWTSigner_VerifyToken_Success(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	tenantID := uuid.New()
	claims := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-123",
			Issuer:    "https://auth.example.com",
			TenantID:  tenantID,
			Subject:   "user-sub",
			ClientID:  "client-id",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
		Scopes: []string{"openid"},
	}

	tokenStr, err := signer.SignAccessToken(ctx, claims, model.AlgRS256)
	if err != nil {
		t.Fatalf("failed to sign access token: %v", err)
	}

	verifiedClaims, err := signer.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("unexpected verification error: %v", err)
	}

	if verifiedClaims["sub"] != "user-sub" {
		t.Errorf("expected sub 'user-sub', got %v", verifiedClaims["sub"])
	}
}

func TestJWTSigner_VerifyToken_Failures(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()
	tenantID := uuid.New()

	// 1. Mismatched method: HMAC token
	tokenHMAC := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "test"})
	tokenStrHMAC, _ := tokenHMAC.SignedString([]byte("secret"))
	_, err := signer.VerifyToken(tokenStrHMAC)
	if err == nil {
		t.Error("expected error for HMAC signing method, got nil")
	}

	// 2. Missing kid header
	// Sign using key directly to bypass kid injection
	keyring, err := signer.getOrCreateKeyring(ctx, "auth.example.com", "https://auth.example.com")
	if err != nil {
		t.Fatalf("failed to get keyring: %v", err)
	}
	privateKey := keyring.Keys[keyring.ActiveKids[model.AlgRS256]]
	tokenNoKid := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "user-sub"})
	tokenStrNoKid, _ := tokenNoKid.SignedString(privateKey)
	_, err = signer.VerifyToken(tokenStrNoKid)
	if err == nil || !strings.Contains(err.Error(), "missing kid") {
		t.Errorf("expected missing kid error, got: %v", err)
	}

	// 3. Expired token
	claimsExpired := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-expired",
			Issuer:    "https://auth.example.com",
			TenantID:  tenantID,
			Subject:   "user-sub",
			ClientID:  "client-id",
			IssuedAt:  time.Now().UTC().Add(-2 * time.Hour).Unix(),
			ExpiresAt: time.Now().UTC().Add(-time.Hour).Unix(),
		},
	}
	tokenStrExpired, err := signer.SignAccessToken(ctx, claimsExpired, model.AlgRS256)
	if err != nil {
		t.Fatalf("failed to sign expired token: %v", err)
	}
	_, err = signer.VerifyToken(tokenStrExpired)
	if err == nil || !strings.Contains(err.Error(), "token is expired") {
		t.Errorf("expected token is expired error, got: %v", err)
	}

	// 4. Unknown key / Key not found for kid
	signerEmpty := newTestSigner(t)
	tokenWithKid := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "user-sub"})
	tokenWithKid.Header["kid"] = "unknown-kid"
	tokenStrWithKid, _ := tokenWithKid.SignedString(privateKey)
	_, err = signerEmpty.VerifyToken(tokenStrWithKid)
	if err == nil || !strings.Contains(err.Error(), "key not found") {
		t.Errorf("expected key not found error, got: %v", err)
	}
}

func TestJWTSigner_IssuerEmpty(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()
	tenantID := uuid.New()

	// 1. Assert failure for SignAccessToken when Issuer is missing
	claimsAccess := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-fallback",
			TenantID:  tenantID,
			Subject:   "user-sub",
			ClientID:  "client-id",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
	}
	_, err := signer.SignAccessToken(ctx, claimsAccess, model.AlgRS256)
	if err == nil {
		t.Fatal("expected error when signing access token with an empty issuer, got nil")
	}

	// 2. Assert failure for SignIDToken when Issuer is missing
	claimsID := model.OIDCTokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "id-fallback",
			TenantID:  tenantID,
			Subject:   "user-sub",
			ClientID:  "client-id",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
		Audience: "client-id",
		AuthTime: time.Now().UTC().Unix(),
	}
	_, err = signer.SignIDToken(ctx, claimsID, []string{"openid"}, model.AlgRS256)
	if err == nil {
		t.Fatal("expected error when signing ID token with an empty issuer, got nil")
	}

	// 3. Assert failure for SignLogoutToken when Issuer is missing
	claimsLogout := model.LogoutTokenClaims{
		TokenID:  "logout-fallback",
		Subject:  "https://auth.example.com",
		Audience: "client-id",
		IssuedAt: time.Now().UTC().Unix(),
	}
	_, err = signer.SignLogoutToken(ctx, claimsLogout, model.AlgRS256)
	if err == nil {
		t.Fatal("expected error when signing logout token with an empty issuer, got nil")
	}
}

func getKidByKty(jwks []map[string]any, kty string) string {
	for _, k := range jwks {
		if k["kty"] == kty {
			return k["kid"].(string)
		}
	}
	return ""
}

func TestJWTSigner_RotateKeys(t *testing.T) {
	ctx := context.Background()
	storageRepo := newMockStorage()
	domain := "test-tenant.com"
	scheme := "https"

	// A. Initial setup phase with the baseline clock timestamp value
	currentTime := time.Now().UTC()
	initialClock := portmock.NewMockClock(currentTime)

	signer1, _ := NewJWTSigner(storageRepo, initialClock, http.DefaultClient, "thisisa32byteplaintextsecretkey!", "test-tenant.com", "unittest")

	// Initialize the original keyset state inside memory map cache
	jwks, err := signer1.JWKSForTenant(ctx, domain, scheme)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(jwks) != 2 {
		t.Fatalf("expected 2 keys in JWKS, got %d", len(jwks))
	}

	initialRSKid := getKidByKty(jwks, "RSA")

	// B. Advanced rotation phase using a new clock instance set 5 minutes ahead
	// This guarantees that s.clock.Now().UnixNano() calculates a distinct suffix!
	advancedTime := currentTime.Add(5 * time.Minute)
	rotatedClock := portmock.NewMockClock(advancedTime)

	// Build a fresh signer container sharing the exact same storage memory context
	signer2, _ := NewJWTSigner(storageRepo, rotatedClock, http.DefaultClient, "thisisa32byteplaintextsecretkey!", "test-tenant.com", "unittest")

	// Prime the signer2 memory map cache with the initial keyring footprint
	_, _ = signer2.JWKSForTenant(ctx, domain, scheme)

	// Execute key rotation under the advanced timeline state configuration
	if err := signer2.RotateKeys(ctx, domain); err != nil {
		t.Fatalf("unexpected key rotation error: %v", err)
	}

	// Verify JWKS transitions cleanly
	jwksRotated, err := signer2.JWKSForTenant(ctx, domain, scheme)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(jwksRotated) != 4 {
		t.Fatalf("expected 4 keys in JWKS after rotation, got %d", len(jwksRotated))
	}

	activeRSKid := getKidByKty(jwksRotated, "RSA")
	if activeRSKid == initialRSKid {
		t.Fatal("expected Active RS256 Kid to change after key rotation")
	}
}

func TestJWTSigner_RotateKeys_NoDowntime(t *testing.T) {
	ctx := context.Background()
	storageRepo := newMockStorage()
	domain := "test-tenant.com"
	issuer := "https://" + domain
	tenantID := uuid.New()

	// 1. PHASE 1: Sign token with the initial keyset baseline
	currentTime := time.Now().UTC()
	initialClock := portmock.NewMockClock(currentTime)
	signer1, _ := NewJWTSigner(storageRepo, initialClock, http.DefaultClient, "thisisa32byteplaintextsecretkey!", "test-tenant.com", "unittest")

	claims1 := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-1",
			Issuer:    issuer,
			TenantID:  tenantID,
			Subject:   "user-1",
			ClientID:  "client-1",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
	}
	tokenStr1, err := signer1.SignAccessToken(ctx, claims1, model.AlgRS256)
	if err != nil {
		t.Fatalf("unexpected signing error: %v", err)
	}

	// 2. PHASE 2: Rotate keys using a fresh signer with an advanced clock (5 minutes ahead)
	// This forces UnixNano() to generate a completely distinct, unique suffix string!
	advancedTime := currentTime.Add(5 * time.Minute)
	rotatedClock := portmock.NewMockClock(advancedTime)
	signer2, _ := NewJWTSigner(storageRepo, rotatedClock, http.DefaultClient, "thisisa32byteplaintextsecretkey!", "test-tenant.com", "unittest")

	// Prime signer2's memory map cache with the initial keyring data footprint from the DB
	_, _ = signer2.JWKSForTenant(ctx, domain, "https")

	// Execute key rotation smoothly
	if err := signer2.RotateKeys(ctx, domain); err != nil {
		t.Fatalf("unexpected key rotation error: %v", err)
	}

	// 3. PHASE 3: Sign a second token using the newly rotated keyset
	claims2 := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID:   "token-2",
			Issuer:    issuer,
			TenantID:  tenantID,
			Subject:   "user-1",
			ClientID:  "client-1",
			IssuedAt:  time.Now().UTC().Unix(),
			ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		},
	}
	tokenStr2, err := signer2.SignAccessToken(ctx, claims2, model.AlgRS256)
	if err != nil {
		t.Fatalf("unexpected signing error: %v", err)
	}

	// 4. PHASE 4: Verify BOTH tokens are still fully verifiable on the active cluster
	// Verification checks use signer2 because its cache contains all 4 keys (2 old + 2 new)
	claimsVerified1, err := signer2.VerifyToken(tokenStr1)
	if err != nil {
		t.Fatalf("failed to verify token signed with initial key: %v", err)
	}
	if claimsVerified1["jti"] != "token-1" {
		t.Errorf("expected token-1, got %v", claimsVerified1["jti"])
	}

	claimsVerified2, err := signer2.VerifyToken(tokenStr2)
	if err != nil {
		t.Fatalf("failed to verify token signed with rotated key: %v", err)
	}
	if claimsVerified2["jti"] != "token-2" {
		t.Errorf("expected token-2, got %v", claimsVerified2["jti"])
	}
}

type mockStorage struct {
	deks    map[uuid.UUID][]byte
	nonces  map[uuid.UUID][]byte
	keys    map[uuid.UUID][]model.SigningKey
	tenants map[string]*model.Tenant
}

func newMockStorage() *mockStorage {
	tID := uuid.New()
	return &mockStorage{
		deks:   make(map[uuid.UUID][]byte),
		nonces: make(map[uuid.UUID][]byte),
		keys:   make(map[uuid.UUID][]model.SigningKey),
		tenants: map[string]*model.Tenant{
			"auth.example.com": {
				ID:       tID,
				Domain:   "auth.example.com",
				Scheme:   "https",
				IsActive: true,
			},
			"test-tenant.com": {
				ID:       tID,
				Domain:   "test-tenant.com",
				Scheme:   "https",
				IsActive: true,
			},
			"default": {
				ID:       tID,
				Domain:   "default",
				Scheme:   "https",
				IsActive: true,
			},
		},
	}
}

func (m *mockStorage) GetTenantDEK(ctx context.Context, tenantUUID uuid.UUID) ([]byte, []byte, error) {
	return m.deks[tenantUUID], m.nonces[tenantUUID], nil
}

func (m *mockStorage) InsertTenantDEK(ctx context.Context, tenantUUID uuid.UUID, encryptedDEK, nonce []byte) error {
	m.deks[tenantUUID] = encryptedDEK
	m.nonces[tenantUUID] = nonce
	return nil
}

func (m *mockStorage) GetActiveSigningKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	return m.keys[tenantUUID], nil
}

func (m *mockStorage) GetActiveVerificationKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	return m.keys[tenantUUID], nil
}

func (m *mockStorage) InsertSigningKey(ctx context.Context, tenantUUID uuid.UUID, key model.SigningKey, encryptedPrivateKey, nonce []byte) (string, error) {
	if key.Kid == "" {
		key.Kid = uuid.New().String()
	}
	key.RawEncryptedPrivateKey = encryptedPrivateKey
	key.CryptoNonce = nonce
	// Append the new active signing key
	m.keys[tenantUUID] = append(m.keys[tenantUUID], key)
	return key.Kid, nil
}

func (m *mockStorage) RotateSigningKeys(ctx context.Context, tenantUUID uuid.UUID) error {
	// Clear old keys out of the active slice or mark them verification-only
	// to allow the newly inserted keys to float to the top
	m.keys[tenantUUID] = nil
	return nil
}

func (m *mockStorage) ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error) {
	t, ok := m.tenants[domain]
	if !ok {
		for _, v := range m.tenants {
			return v, nil
		}
	}
	return t, nil
}

func newTestSigner(t *testing.T) *JWTSigner {
	// A standard dynamic evaluation functions perfectly for your basic token tests
	staticClock := portmock.NewMockClock(time.Now().UTC())

	signer, err := NewJWTSigner(newMockStorage(), staticClock, http.DefaultClient, "thisisa32byteplaintextsecretkey!", "default", "unittest")
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}
	return signer
}

// TestNewJWTSignerMasterKeyParsing verifies the hybrid evaluation strategies
// introduced to support raw, hex, and base64 encoded SPREZZ_MASTER_KEY layouts.
func TestNewJWTSignerMasterKeyParsing(t *testing.T) {
	tests := []struct {
		name        string
		masterKey   string
		expectError bool
		expectedLen int
	}{
		{
			name:        "Raw Text Key 32 Bytes Compliant",
			masterKey:   "thisisa32byteplaintextsecretkey!", // Exactly 32 characters
			expectError: false,
			expectedLen: 32,
		},
		{
			name:        "Hex Key Generated via OpenSSL (64 Hex Characters)",
			masterKey:   "6465762d61646d696e2d7365637265742d646f6e742d7573652d696e2d70726f", // 64 Hex chars -> 32 binary bytes
			expectError: false,
			expectedLen: 32,
		},
		{
			name:        "Base64 Encoded Key Translating to 32 Bytes",
			masterKey:   base64.StdEncoding.EncodeToString([]byte("thisisa32byteplaintextsecretkey!")), // Valid 32-byte Base64 token
			expectError: false,
			expectedLen: 32,
		},
		{
			name:        "Invalid Length Plaintext Triggers Failure",
			masterKey:   "shortkey", // Insufficient key length
			expectError: true,
		},
		{
			name:        "Invalid 48-byte Base64 Decoding Triggers Failure",
			masterKey:   base64.StdEncoding.EncodeToString([]byte("this_is_an_invalidly_padded_forty_eight_byte_key")), // Decodes to 48 binary bytes -> Rejected
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Constructor validates fields first; storage references can remain nil here
			signer, err := NewJWTSigner(nil, nil, http.DefaultClient, tt.masterKey, "default", "unittest")

			if tt.expectError {
				if err == nil {
					t.Fatalf("expected initialization validation error but constructor returned green")
				}
				return
			}

			if err != nil {
				t.Fatalf("failed to initialize cryptographic boundaries: %v", err)
			}

			if len(signer.masterKey) != tt.expectedLen {
				t.Errorf("signer internal key footprint mismatch: expected %d bytes, got %d", tt.expectedLen, len(signer.masterKey))
			}

			if signer.adminDomain != "default" {
				t.Errorf("signer adminDomain not initialized correctly: expected 'default', got '%s'", signer.adminDomain)
			}

			if signer.appEnv != "unittest" {
				t.Errorf("signer appEnv not initialized correctly: expected 'unittest', got '%s'", signer.appEnv)
			}

			if signer.httpClient != http.DefaultClient {
				t.Errorf("signer httpClient was not initialized correctly")
			}
		})
	}
}

func signedTokenFor(t *testing.T, signer *JWTSigner, issuedAgo, expiredAgo time.Duration) string {
	t.Helper()
	now := time.Now().UTC()
	token, err := signer.SignAccessToken(context.Background(), model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID: "hint", Issuer: "https://auth.example.com", TenantID: uuid.New(), Subject: "user-sub", ClientID: "c",
			IssuedAt: now.Add(-issuedAgo).Unix(), ExpiresAt: now.Add(-expiredAgo).Unix(),
		},
	}, model.AlgRS256)
	require.NoError(t, err)
	return token
}

func signedIDTokenFor(t *testing.T, signer *JWTSigner, issuedAgo, expiredAgo time.Duration) string {
	t.Helper()
	now := time.Now().UTC()
	token, err := signer.SignIDToken(context.Background(), model.OIDCTokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			TokenID: "hint", Issuer: "https://auth.example.com", TenantID: uuid.New(), Subject: "user-sub", ClientID: "c",
			IssuedAt: now.Add(-issuedAgo).Unix(), ExpiresAt: now.Add(-expiredAgo).Unix(),
		},
	}, []string{"openid"}, model.AlgRS256)
	require.NoError(t, err)
	return token
}

// The signer signs access tokens and logout tokens with the same keys as ID tokens, so a valid signature alone does
// not make a token an id_token_hint: it would let any access token end a session.
func TestJWTSigner_VerifyLogoutHint_RefusesTokensThatAreNotIDTokens(t *testing.T) {
	signer := newTestSigner(t)

	t.Run("an access token", func(t *testing.T) {
		_, err := signer.VerifyLogoutHint(signedTokenFor(t, signer, 2*time.Hour, time.Hour))

		require.ErrorContains(t, err, "not an ID token")
	})

	t.Run("a logout token", func(t *testing.T) {
		logout, err := signer.SignLogoutToken(context.Background(), model.LogoutTokenClaims{
			Issuer: "https://auth.example.com", Subject: "user-sub", Audience: "c", IssuedAt: time.Now().Unix(), TokenID: "j", SessionID: "sid",
		}, model.AlgRS256)
		require.NoError(t, err)

		_, err = signer.VerifyLogoutHint(logout)

		require.ErrorContains(t, err, "not an ID token")
	})
}

// OpenID Connect RP-Initiated Logout: a provider accepts an expired ID token as a hint, because people sign out long
// after the token was issued.
func TestJWTSigner_VerifyLogoutHint_AcceptsAnExpiredToken(t *testing.T) {
	signer := newTestSigner(t)
	expired := signedIDTokenFor(t, signer, 2*time.Hour, time.Hour)

	_, strictErr := signer.VerifyToken(expired)
	require.Error(t, strictErr, "the strict check still refuses an expired token")

	claims, err := signer.VerifyLogoutHint(expired)

	require.NoError(t, err)
	assert.Equal(t, "user-sub", claims["sub"])
}

func TestJWTSigner_VerifyLogoutHint_StillRefusesAnythingThatIsNotOurs(t *testing.T) {
	signer := newTestSigner(t)
	ctx := context.Background()

	t.Run("a token signed by somebody else's key", func(t *testing.T) {
		other := newTestSigner(t) // another keyring, another keys
		foreign := signedIDTokenFor(t, other, 2*time.Hour, time.Hour)

		_, err := signer.VerifyLogoutHint(foreign)

		require.Error(t, err, "expiry is waived, never the signature")
	})

	t.Run("a token with a tampered payload", func(t *testing.T) {
		token := signedIDTokenFor(t, signer, 2*time.Hour, time.Hour)
		parts := strings.Split(token, ".")
		require.Len(t, parts, 3)
		tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","sid":"someone-elses-session"}`)) + "." + parts[2]

		_, err := signer.VerifyLogoutHint(tampered)

		require.Error(t, err)
	})

	t.Run("an HMAC token", func(t *testing.T) {
		hmac, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "x"}).SignedString([]byte("secret"))

		_, err := signer.VerifyLogoutHint(hmac)

		require.Error(t, err)
	})

	t.Run("an unsigned token", func(t *testing.T) {
		unsigned, _ := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"sub": "x"}).SignedString(jwt.UnsafeAllowNoneSignatureType)

		_, err := signer.VerifyLogoutHint(unsigned)

		require.Error(t, err)
	})

	t.Run("a token without a key id", func(t *testing.T) {
		keyring, err := signer.getOrCreateKeyring(ctx, "auth.example.com", "https://auth.example.com")
		require.NoError(t, err)
		key := keyring.Keys[keyring.ActiveKids[model.AlgRS256]]
		noKid, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "x"}).SignedString(key)

		_, err = signer.VerifyLogoutHint(noKid)

		require.Error(t, err)
	})

	t.Run("garbage", func(t *testing.T) {
		_, err := signer.VerifyLogoutHint("not-a-token")

		require.Error(t, err)
	})
}
