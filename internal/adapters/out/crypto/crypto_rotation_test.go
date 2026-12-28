package crypto

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The key life of a tenant, as the policy of the tests sets it: keys that sign are replaced when they are a day old, the
// next keys are published a quarter of an hour before they sign, and a demoted key verifies for three days.
var testPolicy = port.KeyPolicy{RotationInterval: 24 * time.Hour, LeadTime: 15 * time.Minute, Retention: 72 * time.Hour}

const rotationDomain = "test-tenant.com"

// rotationWorld is a signer over a fresh storage, with the keys of its tenant created at the start of the test.
type rotationWorld struct {
	t       *testing.T
	signer  *JWTSigner
	base    *mockStorage
	clock   *portmock.MockClock
	started []string
}

func newRotationWorld(t *testing.T) *rotationWorld {
	t.Helper()
	signer, base, clock := signerWithClock(t)
	first, err := signer.JWKSForTenant(context.Background(), rotationDomain, "https")
	require.NoError(t, err)
	return &rotationWorld{t: t, signer: signer, base: base, clock: clock, started: kidsOf(first)}
}

func kidsOf(jwks []map[string]any) []string {
	kids := make([]string, 0, len(jwks))
	for _, jwk := range jwks {
		kids = append(kids, jwk["kid"].(string))
	}
	return kids
}

func (w *rotationWorld) maintain() port.KeyMaintenance {
	w.t.Helper()
	done, err := w.signer.MaintainKeys(context.Background(), testPolicy)
	require.NoError(w.t, err)
	return done
}

func (w *rotationWorld) tenantID() uuid.UUID { return w.base.tenants[rotationDomain].ID }

func (w *rotationWorld) published() []string {
	w.t.Helper()
	jwks, err := w.signer.JWKSForTenant(context.Background(), rotationDomain, "https")
	require.NoError(w.t, err)
	return kidsOf(jwks)
}

func (w *rotationWorld) signingKid(alg model.SignatureAlgorithm) string {
	w.t.Helper()
	token, err := w.signer.SignAccessToken(context.Background(), accessClaims(), alg)
	require.NoError(w.t, err)
	return headerOf(w.t, token)["kid"].(string)
}

// stagedKeys are the keys that are published and do not sign yet.
func (w *rotationWorld) stagedKeys() []model.SigningKey {
	var out []model.SigningKey
	for _, k := range w.base.keys[w.tenantID()] {
		if k.State() == model.KeyStaged {
			out = append(out, k)
		}
	}
	return out
}

// Nothing happens until the keys that sign are old enough: the maintenance can run as often as it likes.
func TestJWTSigner_MaintainKeys_DoesNothingBeforeTheKeysAreOldEnough(t *testing.T) {
	w := newRotationWorld(t)
	w.clock.Advance(testPolicy.RotationInterval - time.Minute)

	done := w.maintain()

	assert.Equal(t, port.KeyMaintenance{}, done)
	assert.Empty(t, w.stagedKeys())
	assert.ElementsMatch(t, w.started, w.published())
}

// The point of staging: when the keys are old enough the next keys are published at once, one per algorithm, and they
// do not sign yet, so a client with a copy of the key set from before already knows them by the time they do.
func TestJWTSigner_MaintainKeys_PublishesTheNextKeysBeforeTheySign(t *testing.T) {
	w := newRotationWorld(t)
	before := map[model.SignatureAlgorithm]string{}
	for _, alg := range model.SupportedSignatureAlgorithms() {
		before[alg] = w.signingKid(alg)
	}
	w.clock.Advance(testPolicy.RotationInterval)

	done := w.maintain()

	assert.Equal(t, 1, done.Staged, "one tenant had its next keys created")
	staged := w.stagedKeys()
	require.Len(t, staged, keysPerTenant)
	for _, k := range staged {
		assert.Equal(t, w.clock.Now().Add(testPolicy.LeadTime), k.ActivatesAt, "they sign after the lead time")
	}
	assert.Len(t, w.published(), 2*keysPerTenant, "the next keys are published alongside the current ones")
	for alg, kid := range before {
		assert.Equal(t, kid, w.signingKid(alg), "and the current keys still sign")
	}
}

func TestJWTSigner_MaintainKeys_StartsSigningWithTheStagedKeysWhenTheLeadTimeHasPassed(t *testing.T) {
	w := newRotationWorld(t)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	staged := kidsOfKeys(w.stagedKeys())
	w.clock.Advance(testPolicy.LeadTime - time.Second)
	assert.Zero(t, w.maintain().Activated, "a second before the lead time has passed nothing signs with the next keys")

	w.clock.Advance(time.Second)
	done := w.maintain()

	assert.Equal(t, int64(keysPerTenant), done.Activated)
	for _, alg := range model.SupportedSignatureAlgorithms() {
		assert.Contains(t, staged, w.signingKid(alg), "%s now signs with the key that was staged", alg)
	}
	assert.Empty(t, w.stagedKeys())
}

func kidsOfKeys(keys []model.SigningKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.Kid)
	}
	return out
}

// A token signed by the key that was replaced keeps verifying, and so does one signed by the new key.
func TestJWTSigner_MaintainKeys_ThePreviousKeyKeepsVerifyingWhatItSigned(t *testing.T) {
	ctx := context.Background()
	w := newRotationWorld(t)
	old, err := w.signer.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	require.NoError(t, err)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain()

	fresh, err := w.signer.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	require.NoError(t, err)

	assert.NotEqual(t, headerOf(t, old)["kid"], headerOf(t, fresh)["kid"])
	_, err = w.signer.VerifyToken(old)
	assert.NoError(t, err, "the demoted key still verifies what it signed")
	_, err = w.signer.VerifyToken(fresh)
	assert.NoError(t, err)
}

// A demoted key keeps verifying for the retention and is gone after it: from storage, from the published key set and
// from memory.
func TestJWTSigner_MaintainKeys_RetiresDemotedKeysOnlyAfterTheRetention(t *testing.T) {
	w := newRotationWorld(t)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain() // the first keys are demoted now
	w.clock.Advance(testPolicy.Retention - time.Minute)
	assert.Zero(t, w.maintain().Retired, "just inside the retention nothing is retired")
	assert.Subset(t, w.published(), w.started, "the first keys are still published")

	w.clock.Advance(2 * time.Minute)
	done := w.maintain()

	assert.Equal(t, int64(keysPerTenant), done.Retired)
	for _, kid := range w.started {
		assert.NotContains(t, w.published(), kid, "a retired key is no longer published")
	}
	for _, alg := range model.SupportedSignatureAlgorithms() {
		assert.Contains(t, w.published(), w.signingKid(alg), "and the key that signs is")
	}
}

func TestJWTSigner_MaintainKeys_ATokenOfARetiredKeyNoLongerVerifies(t *testing.T) {
	ctx := context.Background()
	w := newRotationWorld(t)
	claims := accessClaims()
	claims.ExpiresAt = time.Now().Add(1000 * time.Hour).Unix()
	old, err := w.signer.SignAccessToken(ctx, claims, model.AlgRS256)
	require.NoError(t, err)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain()
	_, err = w.signer.VerifyToken(old)
	require.NoError(t, err, "after the rotation the demoted key still verifies")

	w.clock.Advance(testPolicy.Retention)
	w.maintain()

	_, err = w.signer.VerifyToken(old)
	assert.Error(t, err, "once the key is retired its tokens are refused")
	fresh, err := w.signer.SignAccessToken(ctx, claims, model.AlgRS256)
	require.NoError(t, err)
	_, err = w.signer.VerifyToken(fresh)
	assert.NoError(t, err, "and the current key is untouched")
}

// However old they get, the keys that sign are never retired or demoted without a successor.
func TestJWTSigner_MaintainKeys_NeverRetiresAKeyThatStillSigns(t *testing.T) {
	w := newRotationWorld(t)
	before := w.signingKid(model.AlgRS256)
	w.base.keys[w.tenantID()] = w.base.keys[w.tenantID()][:keysPerTenant] // nothing was ever staged
	for i := range w.base.keys[w.tenantID()] {
		w.base.keys[w.tenantID()][i].CreatedAt = time.Time{} // and the age of the keys is unknown
	}
	w.clock.Advance(1000 * time.Hour)

	done := w.maintain()

	assert.Zero(t, done.Retired)
	assert.Equal(t, before, w.signingKid(model.AlgRS256))
}

// A node that runs the maintenance while another has activated keys follows what storage says: it signs with the new keys
// and no longer holds the retired ones.
func TestJWTSigner_MaintainKeys_ANodeFollowsWhatAnotherNodeDid(t *testing.T) {
	ctx := context.Background()
	w := newRotationWorld(t)
	other, err := NewJWTSigner(w.base, w.clock, http.DefaultClient, testMasterKey, rotationDomain, "unittest")
	require.NoError(t, err)
	_, err = other.JWKSForTenant(ctx, rotationDomain, "https") // the other node loads the keys it starts with
	require.NoError(t, err)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain() // this node activated the next keys
	stale, err := other.JWKSForTenant(ctx, rotationDomain, "https")
	require.NoError(t, err)
	require.Len(t, stale, keysPerTenant, "the other node has not noticed anything")
	staleToken, err := other.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	require.NoError(t, err)
	require.Equal(t, w.started[0], headerOf(t, staleToken)["kid"], "and signs with the old key")

	_, err = other.MaintainKeys(ctx, testPolicy)
	require.NoError(t, err)

	caught, err := other.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	require.NoError(t, err)
	assert.Equal(t, w.signingKid(model.AlgRS256), headerOf(t, caught)["kid"], "after its maintenance it signs with the active key")
	_, err = w.signer.VerifyToken(caught)
	assert.NoError(t, err)
	_, err = other.VerifyToken(staleToken)
	assert.NoError(t, err, "and still verifies what it signed with the old key")
}

// Two nodes that run the maintenance at the same moment stage once, and both end up signing with the same keys.
func TestJWTSigner_MaintainKeys_TwoNodesStagingTogetherStageOnce(t *testing.T) {
	ctx := context.Background()
	w := newRotationWorld(t)
	other, err := NewJWTSigner(w.base, w.clock, http.DefaultClient, testMasterKey, rotationDomain, "unittest")
	require.NoError(t, err)
	w.clock.Advance(testPolicy.RotationInterval)

	first := w.maintain()
	second, err := other.MaintainKeys(ctx, testPolicy)
	require.NoError(t, err)

	assert.Equal(t, 1, first.Staged)
	assert.Zero(t, second.Staged, "the second node finds the next keys staged")
	assert.Len(t, w.stagedKeys(), keysPerTenant, "one set of next keys")
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain()
	second, err = other.MaintainKeys(ctx, testPolicy)
	require.NoError(t, err)
	assert.Zero(t, second.Activated, "and finds the keys already signing")
	mine, err := w.signer.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	theirs, err := other.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	assert.Equal(t, headerOf(t, mine)["kid"], headerOf(t, theirs)["kid"])
}

// failingStageStorage cannot store the next keys of one tenant.
type failingStageStorage struct {
	*mockStorage
	failFor uuid.UUID
}

func (f *failingStageStorage) StageSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	if tenantUUID == f.failFor {
		return errors.New("database down")
	}
	return f.mockStorage.StageSigningKeys(ctx, tenantUUID, keys)
}

// A tenant whose next keys cannot be stored is reported, keeps the keys it has, and does not hold up the others.
func TestJWTSigner_MaintainKeys_AFailingTenantDoesNotStopTheOthers(t *testing.T) {
	ctx := context.Background()
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	secondTenant := &model.Tenant{ID: uuid.New(), Domain: "second.example.com", Scheme: "https", IsActive: true}
	base.tenants[secondTenant.Domain] = secondTenant
	firstID := base.tenants[rotationDomain].ID
	signer, err := NewJWTSigner(&failingStageStorage{mockStorage: base, failFor: firstID}, clock, http.DefaultClient, testMasterKey, rotationDomain, "unittest")
	require.NoError(t, err)
	for _, domain := range []string{rotationDomain, secondTenant.Domain} {
		_, err = signer.JWKSForTenant(ctx, domain, "https")
		require.NoError(t, err)
	}
	clock.Advance(testPolicy.RotationInterval)
	before, err := signer.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	require.NoError(t, err)

	done, err := signer.MaintainKeys(ctx, testPolicy)

	require.Error(t, err, "the failure is reported")
	assert.Equal(t, 1, done.Staged, "the other tenant was still given its next keys")
	assert.Len(t, base.keys[secondTenant.ID], 2*keysPerTenant)
	assert.Len(t, base.keys[firstID], keysPerTenant, "the tenant that failed has the keys it had")
	_, err = signer.VerifyToken(before)
	assert.NoError(t, err, "and still signs and verifies")
}

// What the rotation of the administrative tenant alone left out: every tenant has its keys replaced.
func TestJWTSigner_MaintainKeys_RotatesEveryTenant(t *testing.T) {
	ctx := context.Background()
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	base.tenants = map[string]*model.Tenant{} // the fake gives its tenants one id; these have an id each
	for _, domain := range []string{rotationDomain, "a.example.com", "b.example.com"} {
		base.tenants[domain] = &model.Tenant{ID: uuid.New(), Domain: domain, Scheme: "https", IsActive: true}
	}
	signer, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, rotationDomain, "unittest")
	require.NoError(t, err)
	for domain := range base.tenants {
		_, err = signer.JWKSForTenant(ctx, domain, "https")
		require.NoError(t, err)
	}
	clock.Advance(testPolicy.RotationInterval)

	staged, err := signer.MaintainKeys(ctx, testPolicy)
	require.NoError(t, err)
	clock.Advance(testPolicy.LeadTime)
	activated, err := signer.MaintainKeys(ctx, testPolicy)
	require.NoError(t, err)

	assert.Equal(t, len(base.tenants), staged.Staged)
	assert.Equal(t, int64(len(base.tenants)*keysPerTenant), activated.Activated)
	for domain, tenant := range base.tenants {
		active, err := base.GetActiveSigningKeys(ctx, tenant.ID)
		require.NoError(t, err)
		assert.Len(t, active, keysPerTenant, domain)
		for _, k := range active {
			assert.True(t, k.CreatedAt.After(clock.Now().Add(-testPolicy.RotationInterval)), "%s signs with keys created by the rotation", domain)
		}
	}
}

// testMasterKey is a throwaway key in the format SPREZZ_MASTER_KEY takes: a prefix naming the encoding, then 32 random bytes.
const testMasterKey = "hex:9d88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad"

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

// The key IDs of two key sets of a tenant have to differ even when the clock reads the same moment: the clock truncates to
// whole seconds, as the dates of a JWT are, and a tenant has one row per key ID. The first version of the suffix was the
// time and repeated within a second, so a rotation right after the first keys was refused.
func TestKeySets_MadeAtTheSameMomentGetDifferentKeyIDs(t *testing.T) {
	signer := newTestSigner(t)
	dek := tenantKey{key: make([]byte, 32), nonce: []byte("nonce")}

	first, err := signer.generateKeySet("https://id.example.com", dek)
	require.NoError(t, err)
	second, err := signer.generateKeySet("https://id.example.com", dek)
	require.NoError(t, err)

	require.Len(t, first.records, len(model.SupportedSignatureAlgorithms()))
	seen := map[string]bool{}
	for _, set := range [][]model.SigningKey{first.records, second.records} {
		for _, key := range set {
			assert.True(t, strings.HasPrefix(key.Kid, "kid-"+strings.ToLower(key.Algorithm)+"-"), "the kid still names its algorithm: %s", key.Kid)
			assert.False(t, seen[key.Kid], "no key ID twice: %s", key.Kid)
			seen[key.Kid] = true
		}
	}
	assert.Len(t, seen, 2*len(model.SupportedSignatureAlgorithms()))
}

func TestKeySets_AllTheKeysOfOneSetShareOneSuffixAndAreToldApartByAlgorithm(t *testing.T) {
	signer := newTestSigner(t)

	set, err := signer.generateKeySet("https://id.example.com", tenantKey{key: make([]byte, 32), nonce: []byte("nonce")})
	require.NoError(t, err)

	suffixes := map[string]bool{}
	for _, key := range set.records {
		suffixes[key.Kid[strings.LastIndex(key.Kid, "-"):]] = true
	}
	assert.Len(t, suffixes, 1, "one suffix names the set")
	for suffix := range suffixes {
		assert.Len(t, suffix, 1+16, "a dash and 8 random bytes in hex")
	}
}
