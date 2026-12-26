package crypto

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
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
	if !ok || len(keys) != keysPerTenant {
		t.Fatalf("expected %d keys in JWKS (RSA, ECDSA and Ed25519), got %v", keysPerTenant, len(keys))
	}

	var kinds []string
	for _, k := range keys {
		obj, ok := k.(map[string]any)
		if !ok {
			t.Fatalf("JWK is not a JSON object")
		}
		kinds = append(kinds, obj["kty"].(string))
	}
	assert.ElementsMatch(t, []string{"RSA", "EC", "OKP"}, kinds, "one key of each family")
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
	if len(m.deks[tenantUUID]) > 0 {
		return port.ErrTenantDEKExists
	}
	m.deks[tenantUUID] = encryptedDEK
	m.nonces[tenantUUID] = nonce
	return nil
}

func (m *mockStorage) GetActiveSigningKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	var active []model.SigningKey
	for _, k := range m.keys[tenantUUID] {
		if k.IsActiveSigning {
			active = append(active, k)
		}
	}
	return active, nil
}

func (m *mockStorage) GetActiveVerificationKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	return m.keys[tenantUUID], nil
}

func (m *mockStorage) InsertSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	return m.add(tenantUUID, keys)
}

// StageSigningKeys stores keys as the next keys: published, not signing yet. A tenant with staged keys refuses more.
func (m *mockStorage) StageSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	for _, k := range m.keys[tenantUUID] {
		if k.State() == model.KeyStaged {
			return port.ErrSigningKeyConflict
		}
	}
	for _, k := range keys {
		k.IsActiveSigning = false
		m.keys[tenantUUID] = append(m.keys[tenantUUID], k)
	}
	return nil
}

// ActivateSigningKeys starts signing with the staged keys whose time has come and demotes the ones they replace.
func (m *mockStorage) ActivateSigningKeys(ctx context.Context, now time.Time) (int64, error) {
	var promoted int64
	for tenantID, keys := range m.keys {
		due := map[string]bool{}
		for _, k := range keys {
			if k.State() == model.KeyStaged && !k.ActivatesAt.After(now) {
				due[k.Algorithm] = true
			}
		}
		for i := range keys {
			switch {
			case keys[i].IsActiveSigning && due[keys[i].Algorithm]:
				keys[i].IsActiveSigning, keys[i].DemotedAt = false, now
			case keys[i].State() == model.KeyStaged && !keys[i].ActivatesAt.After(now):
				keys[i].IsActiveSigning = true
				promoted++
			}
		}
		m.keys[tenantID] = keys
	}
	return promoted, nil
}

// TenantsDueForNextKeys lists the tenants whose signing keys are old enough and that have no staged keys.
func (m *mockStorage) TenantsDueForNextKeys(ctx context.Context, activeBefore time.Time, batch int) ([]uuid.UUID, error) {
	var due []uuid.UUID
	for tenantID, keys := range m.keys {
		var newest time.Time
		staged := false
		for _, k := range keys {
			if k.IsActiveSigning && k.CreatedAt.After(newest) {
				newest = k.CreatedAt
			}
			staged = staged || k.State() == model.KeyStaged
		}
		if !newest.IsZero() && !newest.After(activeBefore) && !staged && len(due) < batch {
			due = append(due, tenantID)
		}
	}
	return due, nil
}

// add refuses a second active key of an algorithm, as the database does, and stores nothing then.
func (m *mockStorage) add(tenantUUID uuid.UUID, keys []model.SigningKey) error {
	active := map[string]bool{}
	for _, k := range m.keys[tenantUUID] {
		if k.IsActiveSigning {
			active[k.Algorithm] = true
		}
	}
	for _, k := range keys {
		if active[k.Algorithm] {
			return port.ErrSigningKeyConflict
		}
		active[k.Algorithm] = true
	}
	for _, k := range keys {
		k.IsActiveSigning = true
		m.keys[tenantUUID] = append(m.keys[tenantUUID], k)
	}
	return nil
}

func (m *mockStorage) ResolveTenantByUUID(ctx context.Context, tenantID uuid.UUID) (*model.Tenant, error) {
	for _, t := range m.tenants {
		if t.ID == tenantID {
			return t, nil
		}
	}
	return nil, port.ErrTenantNotFound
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

// RetireSigningKeys drops the keys demoted at or before demotedBefore, as storage does.
func (m *mockStorage) RetireSigningKeys(ctx context.Context, demotedBefore time.Time) (int64, error) {
	var retired int64
	for tenantID, keys := range m.keys {
		kept := keys[:0:0]
		for _, k := range keys {
			if !k.IsActiveSigning && !k.DemotedAt.IsZero() && !k.DemotedAt.After(demotedBefore) {
				retired++
				continue
			}
			kept = append(kept, k)
		}
		m.keys[tenantID] = kept
	}
	return retired, nil
}

// =============================================================================
// The dummy comparison: a refusal that reached no stored hash costs what one that did
// =============================================================================

// The dummy hash is a real Argon2id hash with the parameters of HashCredential, so comparing against it is as much
// work as comparing against a stored credential. A hash that did not parse would return at once and defeat the point.
func TestJWTSigner_CompareAgainstDummyCostsAsMuchAsARealComparison(t *testing.T) {
	signer := newTestSigner(t)
	real, err := signer.HashCredential("a-real-password")
	require.NoError(t, err)

	timeOf := func(f func()) time.Duration {
		f() // warm up: the first run allocates the memory block
		start := time.Now()
		for range 3 {
			f()
		}
		return time.Since(start) / 3
	}
	dummy := timeOf(func() { signer.CompareAgainstDummy("guess") })
	stored := timeOf(func() { _, _ = signer.CompareCredential(real, "guess") })

	// Argon2id at 64 MiB takes tens of milliseconds. An invalid hash would take microseconds, so a generous band
	// separates the two without making the test depend on the speed of the machine.
	assert.Greater(t, dummy, stored/3, "the dummy comparison does the work of a real one (dummy %s, real %s)", dummy, stored)
	assert.Less(t, dummy, stored*3, "and no more (dummy %s, real %s)", dummy, stored)
}

func TestJWTSigner_TheDummyHashIsMadeOnceAndIsValid(t *testing.T) {
	signer := newTestSigner(t)

	signer.CompareAgainstDummy("x")
	first := signer.dummyHash
	signer.CompareAgainstDummy("y")

	assert.Equal(t, first, signer.dummyHash, "the same hash serves every call")
	match, err := signer.CompareCredential(signer.dummyHash, "x")
	assert.NoError(t, err, "it parses as an Argon2id hash")
	assert.False(t, match, "and it matches no credential a caller can present")
}

func TestJWTSigner_TheFallbackDummyHashIsValidToo(t *testing.T) {
	match, err := newTestSigner(t).CompareCredential(fallbackDummyHash, "x")

	assert.NoError(t, err)
	assert.False(t, match)
}

func TestJWTSigner_CompareAgainstDummyIsSafeConcurrently(t *testing.T) {
	signer := newTestSigner(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signer.CompareAgainstDummy("x")
		}()
	}
	wg.Wait()

	assert.NotEmpty(t, signer.dummyHash)
}

// =============================================================================
// Hash capacity: a node hashes only so many passwords at once, and says so when it is full
// =============================================================================

// fillHashSlots takes every slot, as if that many hashes were running, and returns what frees them again.
func fillHashSlots(signer *JWTSigner) (release func()) {
	n := cap(signer.hashSlots)
	for range n {
		signer.hashSlots <- struct{}{}
	}
	return func() {
		for range n {
			<-signer.hashSlots
		}
	}
}

func TestJWTSigner_AFullNodeAnswersBusyInsteadOfQueueingForever(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(2, 50*time.Millisecond)
	hash, err := signer.HashCredential("pw")
	require.NoError(t, err)
	release := fillHashSlots(signer)
	defer release()

	start := time.Now()
	_, hashErr := signer.HashCredential("another")
	match, cmpErr := signer.CompareCredential(hash, "pw")

	assert.ErrorIs(t, hashErr, port.ErrBusy)
	assert.ErrorIs(t, cmpErr, port.ErrBusy)
	assert.False(t, match, "a busy node gives no verdict, and certainly not a yes")
	assert.Less(t, time.Since(start), time.Second, "the wait is bounded")
}

func TestJWTSigner_ARequestThatWaitsGetsTheSlotWhenOneFreesUp(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(1, 5*time.Second)
	release := fillHashSlots(signer)
	done := make(chan error, 1)
	go func() {
		_, err := signer.HashCredential("pw")
		done <- err
	}()

	time.Sleep(50 * time.Millisecond) // it is waiting
	release()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting request was not served after a slot was freed")
	}
}

// Every path gives its slot back, or the node would run out of them one by one.
func TestJWTSigner_SlotsAreGivenBack(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(1, 50*time.Millisecond)
	hash, err := signer.HashCredential("pw")
	require.NoError(t, err)

	_, _ = signer.CompareCredential(hash, "pw")
	_, _ = signer.CompareCredential(hash, "wrong")
	_, _ = signer.CompareCredential("not-a-hash", "pw") // fails inside the library
	signer.CompareAgainstDummy("x")

	assert.Zero(t, len(signer.hashSlots), "no slot is still held")
}

func TestJWTSigner_NeverMoreHashesThanSlotsRunAtOnce(t *testing.T) {
	const slots = 2
	signer := newTestSigner(t).WithHashLimit(slots, 30*time.Second)
	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !signer.acquireHashSlot() {
				return
			}
			defer signer.releaseHashSlot()
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
		}()
	}
	wg.Wait()

	assert.LessOrEqual(t, int(peak.Load()), slots)
	assert.Equal(t, int32(slots), peak.Load(), "and the slots are used")
}

// The dummy comparison adds load to answer a refusal; on a node that is full it is skipped rather than queued.
func TestJWTSigner_TheDummyComparisonIsSkippedOnAFullNode(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(1, 20*time.Millisecond)
	signer.CompareAgainstDummy("warm up") // makes the dummy hash while a slot is free
	release := fillHashSlots(signer)
	defer release()

	start := time.Now()
	signer.CompareAgainstDummy("x")

	assert.Less(t, time.Since(start), time.Second)
}

func TestJWTSigner_ALimitThatMakesNoSenseFallsBackToTheDefault(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(0, 0)

	assert.Equal(t, DefaultHashConcurrency(), cap(signer.hashSlots))
	assert.Equal(t, DefaultHashWait, signer.hashWait)
	assert.GreaterOrEqual(t, DefaultHashConcurrency(), 2)
}
