package postgres

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sealedUnder is a key sealed with the DEK whose wrapped form has the given nonce.
func sealedUnder(kid, alg, nonce string) model.SigningKey {
	k := sealedKey(kid, alg)
	k.SealedUnder = []byte(nonce)
	return k
}

// rekeyTenant is a tenant with a wrapped DEK (nonce n1) and two keys sealed with it.
func rekeyTenant(t *testing.T, s *PostgresStorage, domain string) seededTenant {
	t.Helper()
	ctx := context.Background()
	tn := seedTenant(t, s, domain, false)
	require.NoError(t, s.InsertTenantDEK(ctx, tn.id, []byte("wrapped-1"), []byte("n1")))
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedUnder("rsa-1", "RS256", "n1"), sealedUnder("ec-1", "ES256", "n1")}))
	return tn
}

func resealedOf(kids ...string) []model.SigningKey {
	keys := make([]model.SigningKey, 0, len(kids))
	for _, kid := range kids {
		keys = append(keys, model.SigningKey{Kid: kid, RawEncryptedPrivateKey: []byte("new-" + kid), CryptoNonce: []byte("nn-" + kid)})
	}
	return keys
}

func storedKeys(t *testing.T, s *PostgresStorage, tn seededTenant) map[string]model.SigningKey {
	t.Helper()
	rows, err := s.GetSigningKeysForRekey(context.Background(), tn.id)
	require.NoError(t, err)
	byKid := map[string]model.SigningKey{}
	for _, r := range rows {
		byKid[r.Kid] = r
	}
	return byKid
}

func TestIntegration_TheWrappedDEKIsReplacedOnlyWhileItIsTheOneExpected(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "rewrap.example.com")

	require.NoError(t, s.RewrapTenantDEK(ctx, tn.id, []byte("n1"), []byte("wrapped-2"), []byte("n2")))
	err := s.RewrapTenantDEK(ctx, tn.id, []byte("n1"), []byte("wrapped-3"), []byte("n3"))

	assert.ErrorIs(t, err, port.ErrDEKChanged)
	wrapped, nonce, err := s.GetTenantDEK(ctx, tn.id)
	require.NoError(t, err)
	assert.Equal(t, []byte("wrapped-2"), wrapped)
	assert.Equal(t, []byte("n2"), nonce)
	assert.Equal(t, []byte("sealed-rsa-1"), storedKeys(t, s, tn)["rsa-1"].RawEncryptedPrivateKey, "re-wrapping touches no signing key")
}

func TestIntegration_ReplacingTheDEKReplacesEverySigningKeyInTheSameStep(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "replace.example.com")
	rotateTo(t, s, tn, time.Now(), sealedUnder("rsa-2", "RS256", "n1")) // rsa-1 is demoted now: still a row to encrypt again

	err := s.ReplaceTenantDEK(ctx, tn.id, []byte("n1"), []byte("wrapped-2"), []byte("n2"), resealedOf("rsa-1", "ec-1", "rsa-2"))

	require.NoError(t, err)
	keys := storedKeys(t, s, tn)
	require.Len(t, keys, 3)
	for kid, key := range keys {
		assert.Equal(t, []byte("new-"+kid), key.RawEncryptedPrivateKey, "%s was encrypted again, demoted keys included", kid)
		assert.Equal(t, []byte("nn-"+kid), key.CryptoNonce)
	}
	_, nonce, _ := s.GetTenantDEK(ctx, tn.id)
	assert.Equal(t, []byte("n2"), nonce)
}

func TestIntegration_ReplacingTheDEKChangesNothingWhenAnythingIsOff(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "replacefail.example.com")

	for name, tt := range map[string]struct {
		expected string
		keys     []model.SigningKey
	}{
		"the DEK was replaced meanwhile": {"other", resealedOf("rsa-1", "ec-1")},
		"a key was stored meanwhile":     {"n1", resealedOf("rsa-1")},
		"a key is not one of the tenant": {"n1", resealedOf("rsa-1", "stranger")},
	} {
		err := s.ReplaceTenantDEK(ctx, tn.id, []byte(tt.expected), []byte("wrapped-2"), []byte("n2"), tt.keys)

		assert.ErrorIs(t, err, port.ErrDEKChanged, name)
	}

	wrapped, _, _ := s.GetTenantDEK(ctx, tn.id)
	assert.Equal(t, []byte("wrapped-1"), wrapped, "the DEK was not replaced")
	assert.Equal(t, []byte("sealed-ec-1"), storedKeys(t, s, tn)["ec-1"].RawEncryptedPrivateKey, "and no key was changed: the update of the first rows was rolled back")
}

func TestIntegration_KeysSealedWithAReplacedDEKAreRefused(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "stale.example.com")
	require.NoError(t, s.RewrapTenantDEK(ctx, tn.id, []byte("n1"), []byte("wrapped-2"), []byte("n2")))
	at := time.Now()
	stale := sealedUnder("stale", "EdDSA", "n1")
	stale.ActivatesAt = at

	assert.ErrorIs(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedUnder("stale", "EdDSA", "n1")}), port.ErrDEKChanged)
	assert.ErrorIs(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stale}), port.ErrDEKChanged)
	assert.ErrorIs(t, s.ReplaceStagedSigningKeys(ctx, tn.id, []model.SigningKey{stale}), port.ErrDEKChanged)
	assert.Len(t, storedKeys(t, s, tn), 2, "none was stored")

	fresh := sealedUnder("fresh", "EdDSA", "n2")
	fresh.ActivatesAt = at
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{fresh}))
}

func TestIntegration_ReplacingStagedKeysDiscardsTheStagedOnesAndNothingElse(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "restage.example.com")
	at := time.Now().Add(15 * time.Minute)
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-2", "RS256", at)}))

	err := s.ReplaceStagedSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-3", "RS256", at), stagedAt("ec-3", "ES256", at)})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1", "rsa-3", "ec-3"}, verifyingKids(t, s, tn), "rsa-2 was discarded, the keys that sign stay")
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, activeKids(t, s, tn))
}

func TestIntegration_ReplacingStagedKeysThatFailStoresNothingAndKeepsTheOldStagedOnes(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "restagefail.example.com")
	at := time.Now().Add(15 * time.Minute)
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-2", "RS256", at)}))

	// the second key reuses a key ID of the tenant, which the (tenant, kid) constraint refuses
	err := s.ReplaceStagedSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-3", "RS256", at), stagedAt("ec-1", "ES256", at)})

	require.Error(t, err)
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1", "rsa-2"}, verifyingKids(t, s, tn), "the discard was rolled back with the failed insert")
}

func TestIntegration_RetiringDemotedKeysOfATenantIgnoresTheirAge(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := rekeyTenant(t, s, "retire.example.com")
	other := rekeyTenant(t, s, "retire-other.example.com")
	now := time.Now()
	rotateTo(t, s, tn, now, sealedUnder("rsa-2", "RS256", "n1"))
	rotateTo(t, s, other, now, sealedUnder("rsa-2", "RS256", "n1"))
	require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("ec-2", "ES256", now.Add(time.Hour))}))

	retired, err := s.RetireDemotedSigningKeys(ctx, tn.id)

	require.NoError(t, err)
	assert.Equal(t, int64(1), retired, "rsa-1 was demoted a moment ago: the retention does not matter")
	assert.ElementsMatch(t, []string{"rsa-2", "ec-1", "ec-2"}, verifyingKids(t, s, tn), "the key that signs and the staged one still verify")
	assert.Len(t, verifyingKids(t, s, other), 3, "another tenant is not touched")
}

// The reason for the lock: a node that stores keys sealed with the DEK it read, and the command that replaces that DEK,
// run at the same moment. Whatever the order, the keys that nothing could open must not be stored: either the node is
// refused, or the replacement is.
func TestIntegration_AReplacementOfTheDEKAndAStoreOfKeysSealedWithTheOldOneNeverBothSucceed(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	refusedNode, refusedReplacement := 0, 0

	for round := range 30 {
		tn := rekeyTenant(t, s, fmt.Sprintf("race%d.example.com", round))
		late := sealedUnder("late", "EdDSA", "n1")
		late.ActivatesAt = time.Now()

		var nodeErr, replaceErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			nodeErr = s.StageSigningKeys(ctx, tn.id, []model.SigningKey{late})
		}()
		go func() {
			defer wg.Done()
			replaceErr = s.ReplaceTenantDEK(ctx, tn.id, []byte("n1"), []byte("wrapped-2"), []byte("n2"), resealedOf("rsa-1", "ec-1"))
		}()
		wg.Wait()

		require.False(t, nodeErr == nil && replaceErr == nil, "round %d: keys sealed with a DEK that was replaced were stored", round)
		if nodeErr != nil {
			assert.ErrorIs(t, nodeErr, port.ErrDEKChanged, "round %d", round)
			refusedNode++
		}
		if replaceErr != nil {
			assert.ErrorIs(t, replaceErr, port.ErrDEKChanged, "round %d", round)
			refusedReplacement++
		}
	}
	t.Logf("the node was refused %d times, the replacement %d times", refusedNode, refusedReplacement)
}
