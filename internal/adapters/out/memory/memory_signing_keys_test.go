package memory

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signingKey(kid, alg string) model.SigningKey {
	return model.SigningKey{Kid: kid, Algorithm: alg, RawEncryptedPrivateKey: []byte("sealed"), CryptoNonce: []byte("nonce")}
}

// The store keeps the rule the database enforces with a unique index: one active signing key per algorithm and tenant.
func TestInsertSigningKeys_ATenantHasOneActiveKeyPerAlgorithm(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256"), signingKey("ec-1", "ES256")}))

	err := s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-2", "RS256"), signingKey("ec-2", "ES256")})

	assert.ErrorIs(t, err, port.ErrSigningKeyConflict)
	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, active, 2, "the keys of the refused insert were not stored")
}

func TestInsertSigningKeys_IsAllOrNothing(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256")}))

	err := s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("ec-1", "ES256"), signingKey("rsa-2", "RS256")})

	require.ErrorIs(t, err, port.ErrSigningKeyConflict)
	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	require.Len(t, active, 1, "the EC key that was fine on its own is not stored when another key of the set is refused")
	assert.Equal(t, "rsa-1", active[0].Kid)
}

func TestInsertSigningKeys_TenantsDoNotShareTheirKeys(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()

	require.NoError(t, s.InsertSigningKeys(ctx, a, []model.SigningKey{signingKey("a-rsa", "RS256")}))
	require.NoError(t, s.InsertSigningKeys(ctx, b, []model.SigningKey{signingKey("b-rsa", "RS256")}))

	active, err := s.GetActiveSigningKeys(ctx, b)
	require.NoError(t, err)
	require.Len(t, active, 1)
	assert.Equal(t, "b-rsa", active[0].Kid)
}

// stagedKey is a key that is published and does not sign until activatesAt.
func stagedKey(kid, alg string, activatesAt time.Time) model.SigningKey {
	k := signingKey(kid, alg)
	k.ActivatesAt = activatesAt
	return k
}

// rotateTo replaces the keys that sign with keys: they are staged, and activated at the given time.
func rotateTo(t *testing.T, s *Storage, tenantID uuid.UUID, at time.Time, keys ...model.SigningKey) {
	t.Helper()
	for i := range keys {
		keys[i].ActivatesAt = at
	}
	require.NoError(t, s.StageSigningKeys(context.Background(), tenantID, keys))
	_, err := s.ActivateSigningKeys(context.Background(), at)
	require.NoError(t, err)
}

func kidsOf(keys []model.SigningKey) []string {
	kids := make([]string, 0, len(keys))
	for _, k := range keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

// A staged key is published and verifies, and does not sign.
func TestStageSigningKeys_PublishesTheKeysWithoutLettingThemSign(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256")}))
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-2", "RS256", at)}))

	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, []string{"rsa-1"}, kidsOf(active), "the current key signs")
	verification, err := s.GetActiveVerificationKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"rsa-1", "rsa-2"}, kidsOf(verification), "and the staged one is published")
}

// One set of next keys per tenant: the first node to stage wins.
func TestStageSigningKeys_ATenantStagesOnce(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	at := time.Now()
	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-2", "RS256", at)}))

	err := s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-3", "RS256", at)})

	assert.ErrorIs(t, err, port.ErrSigningKeyConflict)
}

// The keys start signing when their time has come, and the keys they replace stop signing and keep verifying.
func TestActivateSigningKeys_SwitchesWhenTheTimeHasCome(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256"), signingKey("ec-1", "ES256")}))
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-2", "RS256", at), stagedKey("ec-2", "ES256", at)}))

	early, err := s.ActivateSigningKeys(ctx, at.Add(-time.Second))
	require.NoError(t, err)
	assert.Zero(t, early, "before the time nothing changes")
	promoted, err := s.ActivateSigningKeys(ctx, at)
	require.NoError(t, err)
	again, err := s.ActivateSigningKeys(ctx, at)
	require.NoError(t, err)

	assert.Equal(t, int64(2), promoted)
	assert.Zero(t, again, "running it again, or on another node, finds nothing to do")
	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"rsa-2", "ec-2"}, kidsOf(active))
	verification, err := s.GetActiveVerificationKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, verification, 4, "the replaced keys still verify")
	for _, k := range verification {
		if k.Kid == "rsa-1" || k.Kid == "ec-1" {
			assert.True(t, k.DemotedAt.Equal(at), "a replaced key records when it stopped signing")
		}
	}
}

// Only the algorithms that have a staged key due are replaced: a key without a successor keeps signing.
func TestActivateSigningKeys_ReplacesOnlyTheAlgorithmsThatHaveASuccessor(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256"), signingKey("ec-1", "ES256")}))
	at := time.Now()
	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-2", "RS256", at)}))

	_, err := s.ActivateSigningKeys(ctx, at)
	require.NoError(t, err)

	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"rsa-2", "ec-1"}, kidsOf(active))
}

func TestTenantsDueForNextKeys(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	old, fresh, staged := uuid.New(), uuid.New(), uuid.New()
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	keyCreated := func(kid string, at time.Time) model.SigningKey {
		k := signingKey(kid, "RS256")
		k.CreatedAt = at
		return k
	}
	require.NoError(t, s.InsertSigningKeys(ctx, old, []model.SigningKey{keyCreated("old", now.Add(-48*time.Hour))}))
	require.NoError(t, s.InsertSigningKeys(ctx, fresh, []model.SigningKey{keyCreated("fresh", now.Add(-time.Hour))}))
	require.NoError(t, s.InsertSigningKeys(ctx, staged, []model.SigningKey{keyCreated("staged", now.Add(-48*time.Hour))}))
	require.NoError(t, s.StageSigningKeys(ctx, staged, []model.SigningKey{stagedKey("staged-next", "RS256", now)}))

	due, err := s.TenantsDueForNextKeys(ctx, now.Add(-24*time.Hour), 10)

	require.NoError(t, err)
	assert.Equal(t, []uuid.UUID{old}, due, "the old tenant: the fresh one is too young and the staged one has its next keys")
	limited, err := s.TenantsDueForNextKeys(ctx, now.Add(time.Hour), 1)
	require.NoError(t, err)
	assert.Len(t, limited, 1, "the batch limit holds")
}

func TestInsertTenantDEK_IsSetOnce(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertTenantDEK(ctx, tenantID, []byte("first"), []byte("n1")))

	err := s.InsertTenantDEK(ctx, tenantID, []byte("second"), []byte("n2"))

	assert.ErrorIs(t, err, port.ErrTenantDEKExists)
	dek, nonce, err := s.GetTenantDEK(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, []byte("first"), dek, "the first key stays")
	assert.Equal(t, []byte("n1"), nonce)
}

func TestRetireSigningKeys_RetiresOnlyDemotedKeysPastTheCutoff(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256")}))
	rotateTo(t, s, tenantID, start, signingKey("rsa-2", "RS256"))
	rotateTo(t, s, tenantID, start.Add(48*time.Hour), signingKey("rsa-3", "RS256"))
	// rsa-1 was demoted at start, rsa-2 two days later, rsa-3 signs

	retired, err := s.RetireSigningKeys(ctx, start.Add(24*time.Hour))

	require.NoError(t, err)
	assert.Equal(t, int64(1), retired, "only the key demoted before the cutoff")
	var kids []string
	all, err := s.GetActiveVerificationKeys(ctx, tenantID)
	require.NoError(t, err)
	for _, k := range all {
		kids = append(kids, k.Kid)
	}
	assert.ElementsMatch(t, []string{"rsa-2", "rsa-3"}, kids)
}

func TestRetireSigningKeys_NeverRetiresAKeyThatStillSigns(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256")}))

	retired, err := s.RetireSigningKeys(ctx, time.Now().Add(1000*time.Hour))

	require.NoError(t, err)
	assert.Zero(t, retired)
	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, active, 1)
}
