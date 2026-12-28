package postgres

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sealedKey(kid, alg string) model.SigningKey {
	return model.SigningKey{
		Kid: kid, Algorithm: alg, PublicJWK: map[string]any{"kid": kid, "kty": "RSA"},
		RawEncryptedPrivateKey: []byte("sealed-" + kid), CryptoNonce: []byte("nonce-" + kid),
	}
}

func activeKids(t *testing.T, s *PostgresStorage, tn seededTenant) []string {
	t.Helper()
	keys, err := s.GetActiveSigningKeys(context.Background(), tn.id)
	require.NoError(t, err)
	kids := make([]string, 0, len(keys))
	for _, k := range keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

// stagedAt is a key that is published and signs from activatesAt on.
func stagedAt(kid, alg string, activatesAt time.Time) model.SigningKey {
	k := sealedKey(kid, alg)
	k.ActivatesAt = activatesAt
	return k
}

// rotateTo replaces the keys that sign with keys, the way the maintenance does: they are staged, then activated at at.
func rotateTo(t *testing.T, s *PostgresStorage, tn seededTenant, at time.Time, keys ...model.SigningKey) {
	t.Helper()
	ctx := context.Background()
	for i := range keys {
		keys[i].ActivatesAt = at
	}
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, keys))
	_, err := s.ActivateSigningKeys(ctx, at)
	require.NoError(t, err)
}

func TestIntegration_ATenantHasOneActiveSigningKeyPerAlgorithm(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "keys.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))

	err := s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-2", "RS256"), sealedKey("ec-2", "ES256")})

	assert.ErrorIs(t, err, port.ErrSigningKeyConflict, "the unique index refuses a second active key of an algorithm")
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, activeKids(t, s, tn), "and none of the refused set was stored")
}

// Several nodes that start together all generate keys for a fresh tenant: exactly one of them gets to store them.
func TestIntegration_OnlyOneOfSeveralNodesStoresTheKeysOfAFreshTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "race.example.com", false)

	const nodes = 8
	results := make([]error, nodes)
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{
				sealedKey(fmt.Sprintf("rsa-n%d", i), "RS256"), sealedKey(fmt.Sprintf("ec-n%d", i), "ES256"),
			})
		}()
	}
	wg.Wait()

	var stored, refused int
	for _, err := range results {
		if err == nil {
			stored++
			continue
		}
		assert.ErrorIs(t, err, port.ErrSigningKeyConflict)
		refused++
	}
	assert.Equal(t, 1, stored)
	assert.Equal(t, nodes-1, refused)
	assert.Len(t, activeKids(t, s, tn), 2, "the tenant has one RSA and one EC key")
}

func TestIntegration_ActivationDemotesTheOldKeysAndKeepsThemForVerification(t *testing.T) {
	s := newIntegrationStorage(t)
	tn := seedTenant(t, s, "rotate.example.com", false)
	require.NoError(t, s.InsertSigningKeys(context.Background(), tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))

	rotateTo(t, s, tn, time.Now(), sealedKey("rsa-2", "RS256"), sealedKey("ec-2", "ES256"))

	assert.ElementsMatch(t, []string{"rsa-2", "ec-2"}, activeKids(t, s, tn), "only the new keys sign")
	assert.Len(t, verifyingKids(t, s, tn), 4, "the demoted keys still verify")
}

// A staged key is published and verifies and does not sign until its time has come.
func TestIntegration_AStagedKeyIsPublishedButDoesNotSignUntilItsTime(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "staged.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256")}))
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-2", "RS256", at)}))

	assert.Equal(t, []string{"rsa-1"}, activeKids(t, s, tn), "the current key signs")
	assert.ElementsMatch(t, []string{"rsa-1", "rsa-2"}, verifyingKids(t, s, tn), "the staged key is published")
	early, err := s.ActivateSigningKeys(ctx, at.Add(-time.Second))
	require.NoError(t, err)
	assert.Zero(t, early, "a second early nothing changes")
	assert.Equal(t, []string{"rsa-1"}, activeKids(t, s, tn))

	promoted, err := s.ActivateSigningKeys(ctx, at)
	require.NoError(t, err)
	assert.Equal(t, int64(1), promoted)
	assert.Equal(t, []string{"rsa-2"}, activeKids(t, s, tn))
}

// Several nodes stage the next keys of a tenant at the same moment: exactly one of them gets to.
func TestIntegration_OnlyOneOfSeveralNodesStagesTheNextKeys(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "stagerace.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))
	at := time.Now()

	const nodes = 8
	results := make([]error, nodes)
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = s.StageSigningKeys(ctx, tn.id, []model.SigningKey{
				stagedAt(fmt.Sprintf("rsa-n%d", i), "RS256", at), stagedAt(fmt.Sprintf("ec-n%d", i), "ES256", at),
			})
		}()
	}
	wg.Wait()

	var staged int
	for _, err := range results {
		if err == nil {
			staged++
			continue
		}
		assert.ErrorIs(t, err, port.ErrSigningKeyConflict)
	}
	assert.Equal(t, 1, staged)
	assert.Len(t, verifyingKids(t, s, tn), 4, "two signing keys and one set of two staged ones")
}

// Several nodes activate at the same moment: the keys switch once, and no tenant ends up with two keys that sign.
func TestIntegration_ActivatingOnSeveralNodesAtOnceSwitchesTheKeysOnce(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "activaterace.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))
	at := time.Now()
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-2", "RS256", at), stagedAt("ec-2", "ES256", at)}))

	const nodes = 8
	promoted := make([]int64, nodes)
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			promoted[i], _ = s.ActivateSigningKeys(ctx, at)
		}()
	}
	wg.Wait()

	var total int64
	for _, n := range promoted {
		total += n
	}
	assert.Equal(t, int64(2), total, "each key was promoted by one node only")
	assert.ElementsMatch(t, []string{"rsa-2", "ec-2"}, activeKids(t, s, tn), "one key per algorithm signs")
}

// Staging that cannot store all of its keys stores none, and a failed activation leaves the keys that sign in place.
func TestIntegration_AFailedStagingStoresNothing(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "atomic.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))
	at := time.Now()

	// the second key of the set reuses a key ID that exists already, which the (tenant, kid) constraint refuses
	err := s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-2", "RS256", at), stagedAt("ec-1", "ES256", at)})

	require.Error(t, err)
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, verifyingKids(t, s, tn), "the first key of the set was rolled back with the second")
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, activeKids(t, s, tn))
}

func TestIntegration_TheDataEncryptionKeyIsSetOnce(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "dek.example.com", false)
	require.NoError(t, s.InsertTenantDEK(ctx, tn.id, []byte("first"), []byte("n1")))

	err := s.InsertTenantDEK(ctx, tn.id, []byte("second"), []byte("n2"))

	assert.ErrorIs(t, err, port.ErrTenantDEKExists)
	dek, nonce, err := s.GetTenantDEK(ctx, tn.id)
	require.NoError(t, err)
	assert.Equal(t, []byte("first"), dek)
	assert.Equal(t, []byte("n1"), nonce)
}

func verifyingKids(t *testing.T, s *PostgresStorage, tn seededTenant) []string {
	t.Helper()
	keys, err := s.GetActiveVerificationKeys(context.Background(), tn.id)
	require.NoError(t, err)
	kids := make([]string, 0, len(keys))
	for _, k := range keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

func TestIntegration_ActivationDatesTheDemotionOfTheOldKeys(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "dated.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256")}))
	demotedAt := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	rotateTo(t, s, tn, demotedAt, sealedKey("rsa-2", "RS256"))

	keys, err := s.GetActiveVerificationKeys(ctx, tn.id)

	require.NoError(t, err)
	byKid := map[string]model.SigningKey{}
	for _, k := range keys {
		byKid[k.Kid] = k
	}
	assert.True(t, byKid["rsa-1"].DemotedAt.Equal(demotedAt), "the demoted key records when it stopped signing")
	assert.Equal(t, model.KeyDemoted, byKid["rsa-1"].State())
	assert.True(t, byKid["rsa-2"].DemotedAt.IsZero(), "the key that signs has no demotion date")
	assert.Equal(t, model.KeyActive, byKid["rsa-2"].State())
}

// The schedule reads when the keys that sign were created, so storage keeps the date the application gives.
func TestIntegration_TenantsDueForNextKeys(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	old := seedTenant(t, s, "old.example.com", false)
	young := seedTenant(t, s, "young.example.com", false)
	hasNext := seedTenant(t, s, "hasnext.example.com", false)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	created := func(kid string, at time.Time) model.SigningKey {
		k := sealedKey(kid, "RS256")
		k.CreatedAt = at
		return k
	}
	require.NoError(t, s.InsertSigningKeys(ctx, old.id, []model.SigningKey{created("old", now.Add(-48*time.Hour))}))
	require.NoError(t, s.InsertSigningKeys(ctx, young.id, []model.SigningKey{created("young", now.Add(-time.Hour))}))
	require.NoError(t, s.InsertSigningKeys(ctx, hasNext.id, []model.SigningKey{created("hasnext", now.Add(-48*time.Hour))}))
	require.NoError(t, s.StageSigningKeys(ctx, hasNext.id, []model.SigningKey{stagedAt("hasnext-next", "RS256", now)}))
	seedTenant(t, s, "nokeys.example.com", false)

	due, err := s.TenantsDueForNextKeys(ctx, now.Add(-24*time.Hour), 10)

	require.NoError(t, err)
	assert.Equal(t, []uuid.UUID{old.id}, due, "old: its keys are a day old. young: too new. hasnext: staged already. nokeys: nothing to replace")
	limited, err := s.TenantsDueForNextKeys(ctx, now.Add(time.Hour), 1)
	require.NoError(t, err)
	assert.Len(t, limited, 1, "the batch limit holds")
}

func TestIntegration_RetireKeysDemotedBeforeTheCutoff(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "retire.example.com", false)
	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256")}))
	rotateTo(t, s, tn, start, sealedKey("rsa-2", "RS256"))
	rotateTo(t, s, tn, start.Add(48*time.Hour), sealedKey("rsa-3", "RS256"))

	retired, err := s.RetireSigningKeys(ctx, start.Add(24*time.Hour))

	require.NoError(t, err)
	assert.Equal(t, int64(1), retired, "only the key demoted before the cutoff")
	assert.ElementsMatch(t, []string{"rsa-2", "rsa-3"}, verifyingKids(t, s, tn), "the retired key no longer verifies")
	assert.Equal(t, []string{"rsa-3"}, activeKids(t, s, tn))

	retired, err = s.RetireSigningKeys(ctx, start.Add(24*time.Hour))
	require.NoError(t, err)
	assert.Zero(t, retired, "retiring again finds nothing: it is safe to run on every node")
}

func TestIntegration_RetirementNeverTouchesAKeyThatStillSigns(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "signing.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))

	retired, err := s.RetireSigningKeys(ctx, time.Now().Add(1000*time.Hour))

	require.NoError(t, err)
	assert.Zero(t, retired)
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, activeKids(t, s, tn))
}

// Keys of every tenant are retired by one call, and only the ones past the cutoff.
func TestIntegration_RetirementCoversEveryTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.example.com", false)
	b := seedTenant(t, s, "b.example.com", false)
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tn := range []seededTenant{a, b} {
		require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1-"+tn.id.String()[:4], "RS256")}))
		rotateTo(t, s, tn, old, sealedKey("rsa-2-"+tn.id.String()[:4], "RS256"))
	}

	retired, err := s.RetireSigningKeys(ctx, old.Add(time.Hour))

	require.NoError(t, err)
	assert.Equal(t, int64(2), retired)
	assert.Len(t, verifyingKids(t, s, a), 1)
	assert.Len(t, verifyingKids(t, s, b), 1)
}

const eddsaTestMasterKey = "hex:6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386"

func accessTokenClaims(issuer string) model.TokenClaims {
	return model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{
		TokenID: "t1", Issuer: issuer, TenantID: uuid.New(), Subject: "user-1", ClientID: "c1",
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}}
}

// The signer against the real storage: the Ed25519 key is generated, wrapped with the tenant key, stored in Postgres with
// its public JWK, read back by a second signer (a second node, or a restart) and used to verify what the first one signed.
func TestIntegration_AnEd25519KeyRoundTripsThroughPostgres(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "eddsa.example.com", false)
	clock := portmock.NewMockClock(time.Now().UTC())
	first, err := crypto.NewJWTSigner(s, clock, http.DefaultClient, eddsaTestMasterKey, "eddsa.example.com", "unittest")
	require.NoError(t, err)
	issuer := "https://eddsa.example.com"

	token, err := first.SignAccessToken(ctx, accessTokenClaims(issuer), model.AlgEdDSA)

	require.NoError(t, err)
	stored, err := s.GetActiveSigningKeys(ctx, tn.id)
	require.NoError(t, err)
	algorithms := map[string]bool{}
	for _, k := range stored {
		algorithms[k.Algorithm] = true
	}
	assert.Equal(t, map[string]bool{"RS256": true, "ES256": true, "EdDSA": true}, algorithms, "one active key per algorithm is stored")

	second, err := crypto.NewJWTSigner(s, clock, http.DefaultClient, eddsaTestMasterKey, "eddsa.example.com", "unittest")
	require.NoError(t, err)
	_, err = second.JWKSForTenant(ctx, "eddsa.example.com", "https")
	require.NoError(t, err)
	_, err = second.VerifyToken(token)
	assert.NoError(t, err, "a node that loads the keys from Postgres verifies the token")
	own, err := second.SignAccessToken(ctx, accessTokenClaims(issuer), model.AlgEdDSA)
	require.NoError(t, err)
	_, err = first.VerifyToken(own)
	assert.NoError(t, err, "and both nodes use the same key")
}

// A tenant created before EdDSA was supported has an RSA and an EC key. Its keys load, and the missing Ed25519 key is
// created and stored without touching the other two.
func TestIntegration_ATenantCreatedBeforeEdDSAGetsItsKeyWhenItsKeysLoad(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "legacy.example.com", false)
	clock := portmock.NewMockClock(time.Now().UTC())
	original, err := crypto.NewJWTSigner(s, clock, http.DefaultClient, eddsaTestMasterKey, "legacy.example.com", "unittest")
	require.NoError(t, err)
	_, err = original.JWKSForTenant(ctx, "legacy.example.com", "https")
	require.NoError(t, err)
	_, err = s.pool.Exec(ctx, `DELETE FROM tenant_signing_keys WHERE algorithm = 'EdDSA'`)
	require.NoError(t, err)
	before, err := s.GetActiveSigningKeys(ctx, tn.id)
	require.NoError(t, err)
	require.Len(t, before, 2, "the tenant has the keys it had before EdDSA")

	restarted, err := crypto.NewJWTSigner(s, clock, http.DefaultClient, eddsaTestMasterKey, "legacy.example.com", "unittest")
	require.NoError(t, err)
	token, err := restarted.SignAccessToken(ctx, accessTokenClaims("https://legacy.example.com"), model.AlgEdDSA)

	require.NoError(t, err, "the profile that asks for EdDSA works at once")
	after, err := s.GetActiveSigningKeys(ctx, tn.id)
	require.NoError(t, err)
	assert.Len(t, after, 3)
	kept := map[string]string{}
	for _, k := range before {
		kept[k.Kid] = k.Algorithm
	}
	for _, k := range after {
		if k.Algorithm != "EdDSA" {
			assert.Equal(t, kept[k.Kid], k.Algorithm, "the RSA and EC keys are the ones it had")
		}
	}
	_, err = restarted.VerifyToken(token)
	assert.NoError(t, err)
}
