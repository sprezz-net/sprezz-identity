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

func TestIntegration_RotationDemotesTheOldKeysAndKeepsThemForVerification(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "rotate.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))

	require.NoError(t, s.RotateSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-2", "RS256"), sealedKey("ec-2", "ES256")}, time.Now()))

	assert.ElementsMatch(t, []string{"rsa-2", "ec-2"}, activeKids(t, s, tn), "only the new keys sign")
	verification, err := s.GetActiveVerificationKeys(ctx, tn.id)
	require.NoError(t, err)
	assert.Len(t, verification, 4, "the demoted keys still verify")
}

// The point of the single transaction: a rotation that cannot store its keys must not leave the tenant without any.
func TestIntegration_AFailedRotationLeavesTheTenantItsKeys(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "atomic.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))

	// the second key of the set reuses a key ID that exists already, which the (tenant, kid) constraint refuses
	err := s.RotateSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-2", "RS256"), sealedKey("ec-1", "ES256")}, time.Now())

	require.Error(t, err)
	assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, activeKids(t, s, tn), "the demotion was rolled back with the failed insert")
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

func TestIntegration_RotationDatesTheDemotionOfTheOldKeys(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "dated.example.com", false)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256")}))
	demotedAt := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.RotateSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-2", "RS256")}, demotedAt))

	keys, err := s.GetActiveVerificationKeys(ctx, tn.id)

	require.NoError(t, err)
	byKid := map[string]model.SigningKey{}
	for _, k := range keys {
		byKid[k.Kid] = k
	}
	assert.True(t, byKid["rsa-1"].DemotedAt.Equal(demotedAt), "the demoted key records when it stopped signing")
	assert.True(t, byKid["rsa-2"].DemotedAt.IsZero(), "the key that signs has no demotion date")
}

func TestIntegration_RetireKeysDemotedBeforeTheCutoff(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "retire.example.com", false)
	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256")}))
	require.NoError(t, s.RotateSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-2", "RS256")}, start))
	require.NoError(t, s.RotateSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-3", "RS256")}, start.Add(48*time.Hour)))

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
		require.NoError(t, s.RotateSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-2-"+tn.id.String()[:4], "RS256")}, old))
	}

	retired, err := s.RetireSigningKeys(ctx, old.Add(time.Hour))

	require.NoError(t, err)
	assert.Equal(t, int64(2), retired)
	assert.Len(t, verifyingKids(t, s, a), 1)
	assert.Len(t, verifyingKids(t, s, b), 1)
}
