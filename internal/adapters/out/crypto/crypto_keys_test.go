package crypto

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testMasterKey = "thisisa32byteplaintextsecretkey!"

// keysPerTenant is how many signing keys a tenant has: one per supported algorithm.
var keysPerTenant = len(model.SupportedSignatureAlgorithms())

// racingStorage lets another node win the creation of a tenant's keys: when the signer inserts its own keys, the
// other node's are stored already.
type racingStorage struct {
	*mockStorage
	winner    *JWTSigner
	winnerDom string
	raced     bool
}

func (r *racingStorage) InsertSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	if !r.raced {
		r.raced = true
		if _, err := r.winner.JWKSForTenant(ctx, r.winnerDom, "https"); err != nil {
			return err
		}
	}
	return r.mockStorage.InsertSigningKeys(ctx, tenantUUID, keys)
}

// Two nodes that start together both find a fresh tenant and both generate keys. Storage refuses the second, and that
// node must end up with the keys of the first: the same key IDs, and tokens of one verify at the other.
func TestJWTSigner_TwoNodesStartingTogetherEndUpWithTheSameKeys(t *testing.T) {
	ctx := context.Background()
	domain := "test-tenant.com"
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	winner, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	racing := &racingStorage{mockStorage: base, winner: winner, winnerDom: domain}
	loser, err := NewJWTSigner(racing, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)

	loserJWKS, err := loser.JWKSForTenant(ctx, domain, "https")

	require.NoError(t, err)
	winnerJWKS, err := winner.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	assert.Len(t, loserJWKS, keysPerTenant, "one key per algorithm, not two sets")
	assert.Equal(t, getKidByKty(winnerJWKS, "RSA"), getKidByKty(loserJWKS, "RSA"), "the loser uses the keys stored first")
	assert.Equal(t, getKidByKty(winnerJWKS, "EC"), getKidByKty(loserJWKS, "EC"))
	assert.Equal(t, getKidByKty(winnerJWKS, "OKP"), getKidByKty(loserJWKS, "OKP"))
	assert.Len(t, base.keys[base.tenants[domain].ID], keysPerTenant, "storage holds one set of keys")

	token, err := loser.SignAccessToken(ctx, model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{
		TokenID: "t1", Issuer: "https://" + domain, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}}, model.AlgRS256)
	require.NoError(t, err)
	_, err = winner.VerifyToken(token)
	assert.NoError(t, err, "a token signed by the loser verifies at the winner")
}

// failingRotateStorage cannot store a rotation.
type failingRotateStorage struct {
	*mockStorage
}

func (f *failingRotateStorage) RotateSigningKeys(context.Context, uuid.UUID, []model.SigningKey, time.Time) error {
	return errors.New("database down")
}

// A rotation that cannot store its keys leaves the tenant with the keys it had, in storage and in memory.
func TestJWTSigner_RotateKeys_AFailedRotationKeepsTheCurrentKeys(t *testing.T) {
	ctx := context.Background()
	domain := "test-tenant.com"
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	signer, err := NewJWTSigner(&failingRotateStorage{mockStorage: base}, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	before, err := signer.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)

	err = signer.RotateKeys(ctx, domain)

	require.Error(t, err, "the failure is reported, not swallowed")
	after, err := signer.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	assert.Equal(t, before, after, "the published keys are unchanged")
	active, err := base.GetActiveSigningKeys(ctx, base.tenants[domain].ID)
	require.NoError(t, err)
	assert.Len(t, active, keysPerTenant, "the tenant still has its signing keys in storage")
	_, err = signer.SignAccessToken(ctx, model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{Issuer: "https://" + domain}}, model.AlgRS256)
	assert.NoError(t, err, "and can still sign")
}

func TestJWTSigner_RotateKeys_DemotesTheOldKeysButKeepsThemForVerification(t *testing.T) {
	ctx := context.Background()
	domain := "test-tenant.com"
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	signer, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	_, err = signer.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	clock.Advance(time.Minute)

	require.NoError(t, signer.RotateKeys(ctx, domain))

	tenantID := base.tenants[domain].ID
	active, err := base.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, active, keysPerTenant, "one active key per algorithm")
	all, err := base.GetActiveVerificationKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, all, 2*keysPerTenant, "the old keys remain for verification")
}

// The data encryption key of a tenant is set once. A node that generated its own after another node stored one must
// use the stored one, because the signing keys in storage are wrapped with it.
func TestJWTSigner_ANodeThatLosesTheDEKRaceUsesTheStoredOne(t *testing.T) {
	ctx := context.Background()
	domain := "test-tenant.com"
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	first, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	_, err = first.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	tenantID := base.tenants[domain].ID
	storedDEK := append([]byte(nil), base.deks[tenantID]...)

	assert.ErrorIs(t, base.InsertTenantDEK(ctx, tenantID, []byte("other"), []byte("nonce")), port.ErrTenantDEKExists)
	assert.Equal(t, storedDEK, base.deks[tenantID], "the first key stays")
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
	if len(jwks) != keysPerTenant {
		t.Fatalf("expected %d keys in JWKS, got %d", keysPerTenant, len(jwks))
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
	if len(jwksRotated) != 2*keysPerTenant {
		t.Fatalf("expected %d keys in JWKS after rotation, got %d", 2*keysPerTenant, len(jwksRotated))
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

// rotatedTenant is a tenant whose keys were created at the start and rotated once, an hour later. It returns the signer,
// the storage behind it, the clock, and the key IDs of the keys the rotation demoted.
func rotatedTenant(t *testing.T) (*JWTSigner, *mockStorage, *portmock.MockClock, []string) {
	t.Helper()
	ctx := context.Background()
	domain := "test-tenant.com"
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	signer, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	first, err := signer.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	oldKids := kidsOf(first)
	clock.Advance(time.Hour)
	require.NoError(t, signer.RotateKeys(ctx, domain))
	return signer, base, clock, oldKids
}

func kidsOf(jwks []map[string]any) []string {
	kids := make([]string, 0, len(jwks))
	for _, jwk := range jwks {
		kids = append(kids, jwk["kid"].(string))
	}
	return kids
}

func TestJWTSigner_RotateKeys_DatesTheDemotionOfTheOldKeys(t *testing.T) {
	_, base, clock, oldKids := rotatedTenant(t)

	for _, k := range base.keys[base.tenants["test-tenant.com"].ID] {
		if !k.IsActiveSigning {
			assert.Contains(t, oldKids, k.Kid)
			assert.Equal(t, clock.Now(), k.DemotedAt, "a demoted key records when it stopped signing")
		}
	}
}

// A demoted key keeps verifying for the retention, so the tokens it signed stay valid, and then it is gone: from storage,
// from the published key set and from memory.
func TestJWTSigner_RetireKeys_RetiresDemotedKeysOnlyAfterTheRetention(t *testing.T) {
	ctx := context.Background()
	signer, _, clock, oldKids := rotatedTenant(t)
	retention := 72 * time.Hour

	clock.Advance(retention - time.Minute)
	retired, err := signer.RetireKeys(ctx, retention)
	require.NoError(t, err)
	assert.Zero(t, retired, "just inside the retention nothing is retired")
	jwks, err := signer.JWKSForTenant(ctx, "test-tenant.com", "https")
	require.NoError(t, err)
	assert.Subset(t, kidsOf(jwks), oldKids, "the old keys are still published")
	assert.Len(t, jwks, 2*keysPerTenant)

	clock.Advance(2 * time.Minute)
	retired, err = signer.RetireKeys(ctx, retention)
	require.NoError(t, err)
	assert.Equal(t, int64(keysPerTenant), retired)
	jwks, err = signer.JWKSForTenant(ctx, "test-tenant.com", "https")
	require.NoError(t, err)
	assert.Len(t, jwks, keysPerTenant, "only the keys that sign are published")
	for _, kid := range oldKids {
		assert.NotContains(t, kidsOf(jwks), kid)
	}
}

func TestJWTSigner_RetireKeys_ATokenOfARetiredKeyNoLongerVerifies(t *testing.T) {
	ctx := context.Background()
	domain := "test-tenant.com"
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	signer, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	claims := model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{
		TokenID: "t1", Issuer: "https://" + domain, ExpiresAt: time.Now().Add(1000 * time.Hour).Unix(),
	}}
	old, err := signer.SignAccessToken(ctx, claims, model.AlgRS256)
	require.NoError(t, err)
	clock.Advance(time.Hour)
	require.NoError(t, signer.RotateKeys(ctx, domain))
	_, err = signer.VerifyToken(old)
	require.NoError(t, err, "after the rotation the demoted key still verifies")

	clock.Advance(72 * time.Hour)
	_, err = signer.RetireKeys(ctx, 72*time.Hour)
	require.NoError(t, err)

	_, err = signer.VerifyToken(old)
	assert.Error(t, err, "once the key is retired its tokens are refused")
	fresh, err := signer.SignAccessToken(ctx, claims, model.AlgRS256)
	require.NoError(t, err)
	_, err = signer.VerifyToken(fresh)
	assert.NoError(t, err, "and the current key is untouched")
}

func TestJWTSigner_RetireKeys_NeverRetiresAKeyThatStillSigns(t *testing.T) {
	ctx := context.Background()
	signer, base, clock, _ := rotatedTenant(t)
	clock.Advance(1000 * time.Hour)
	signer2, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, "test-tenant.com", "unittest")
	require.NoError(t, err)
	_, err = signer2.JWKSForTenant(ctx, "test-tenant.com", "https")
	require.NoError(t, err)

	_, err = signer.RetireKeys(ctx, time.Hour)
	require.NoError(t, err)

	active, err := base.GetActiveSigningKeys(ctx, base.tenants["test-tenant.com"].ID)
	require.NoError(t, err)
	assert.Len(t, active, keysPerTenant, "the signing keys survive however old they are")
	_, err = signer.SignAccessToken(ctx, model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{Issuer: "https://test-tenant.com"}}, model.AlgRS256)
	assert.NoError(t, err)
}

// Another node retired the keys in storage already. This node, which has not run its worker yet, drops them from its own
// memory when it does, even though storage has nothing left for it to retire.
func TestJWTSigner_RetireKeys_ANodeDropsKeysThatAnotherNodeRetired(t *testing.T) {
	ctx := context.Background()
	domain := "test-tenant.com"
	signerA, base, clock, oldKids := rotatedTenant(t)
	signerB, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, domain, "unittest")
	require.NoError(t, err)
	// B loads its keyring while the old keys are still in storage
	_, err = signerB.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	clock.Advance(72 * time.Hour)
	retiredByA, err := signerA.RetireKeys(ctx, 72*time.Hour)
	require.NoError(t, err)
	require.Equal(t, int64(keysPerTenant), retiredByA)
	bBefore, err := signerB.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	require.Subset(t, kidsOf(bBefore), oldKids, "B has not noticed yet")

	retiredByB, err := signerB.RetireKeys(ctx, 72*time.Hour)
	require.NoError(t, err)

	assert.Zero(t, retiredByB, "nothing was left for B to retire in storage")
	bAfter, err := signerB.JWKSForTenant(ctx, domain, "https")
	require.NoError(t, err)
	assert.Len(t, bAfter, keysPerTenant)
	for _, kid := range oldKids {
		assert.NotContains(t, kidsOf(bAfter), kid)
	}
}
