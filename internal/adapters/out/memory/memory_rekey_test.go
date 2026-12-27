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

// rekeyTenant is a tenant with a wrapped DEK (nonce "n1") and one set of keys sealed under it.
func rekeyTenant(t *testing.T, s *Storage) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertTenantDEK(ctx, tenantID, []byte("wrapped-1"), []byte("n1")))
	rsa, ec := signingKey("rsa-1", "RS256"), signingKey("ec-1", "ES256")
	rsa.SealedUnder, ec.SealedUnder = []byte("n1"), []byte("n1")
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{rsa, ec}))
	return tenantID
}

func kidsOfStored(t *testing.T, s *Storage, tenantID uuid.UUID) []string {
	t.Helper()
	rows, err := s.GetSigningKeysForRekey(context.Background(), tenantID)
	require.NoError(t, err)
	kids := make([]string, 0, len(rows))
	for _, r := range rows {
		kids = append(kids, r.Kid)
	}
	return kids
}

func TestRewrapTenantDEK_ReplacesTheWrappedKeyWhileItIsTheOneExpected(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := rekeyTenant(t, s)

	require.NoError(t, s.RewrapTenantDEK(ctx, tenantID, []byte("n1"), []byte("wrapped-2"), []byte("n2")))

	wrapped, nonce, err := s.GetTenantDEK(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, []byte("wrapped-2"), wrapped)
	assert.Equal(t, []byte("n2"), nonce)

	err = s.RewrapTenantDEK(ctx, tenantID, []byte("n1"), []byte("wrapped-3"), []byte("n3"))
	assert.ErrorIs(t, err, port.ErrDEKChanged, "n1 is not the nonce of the stored key anymore")
	wrapped, _, _ = s.GetTenantDEK(ctx, tenantID)
	assert.Equal(t, []byte("wrapped-2"), wrapped)
}

func TestReplaceTenantDEK_ReplacesTheKeyAndAllSigningKeysTogether(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := rekeyTenant(t, s)
	resealed := []model.SigningKey{
		{Kid: "rsa-1", RawEncryptedPrivateKey: []byte("new-rsa"), CryptoNonce: []byte("nn1")},
		{Kid: "ec-1", RawEncryptedPrivateKey: []byte("new-ec"), CryptoNonce: []byte("nn2")},
	}

	require.NoError(t, s.ReplaceTenantDEK(ctx, tenantID, []byte("n1"), []byte("wrapped-2"), []byte("n2"), resealed))

	rows, err := s.GetSigningKeysForRekey(ctx, tenantID)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.Equal(t, []byte("new-rsa"), rows[0].RawEncryptedPrivateKey)
	assert.Equal(t, []byte("nn2"), rows[1].CryptoNonce)
	wrapped, nonce, _ := s.GetTenantDEK(ctx, tenantID)
	assert.Equal(t, []byte("wrapped-2"), wrapped)
	assert.Equal(t, []byte("n2"), nonce)
}

func TestReplaceTenantDEK_ChangesNothingWhenAnythingIsOff(t *testing.T) {
	ctx := context.Background()
	resealed := func(kids ...string) []model.SigningKey {
		var keys []model.SigningKey
		for _, kid := range kids {
			keys = append(keys, model.SigningKey{Kid: kid, RawEncryptedPrivateKey: []byte("new"), CryptoNonce: []byte("nn")})
		}
		return keys
	}
	tests := map[string]struct {
		expected string
		keys     []model.SigningKey
	}{
		"the DEK was replaced meanwhile": {"other", resealed("rsa-1", "ec-1")},
		"a key was stored meanwhile":     {"n1", resealed("rsa-1")},
		"a key is not one of the tenant": {"n1", resealed("rsa-1", "stranger")},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewStorage("production")
			tenantID := rekeyTenant(t, s)

			err := s.ReplaceTenantDEK(ctx, tenantID, []byte(tt.expected), []byte("wrapped-2"), []byte("n2"), tt.keys)

			assert.ErrorIs(t, err, port.ErrDEKChanged)
			wrapped, _, _ := s.GetTenantDEK(ctx, tenantID)
			assert.Equal(t, []byte("wrapped-1"), wrapped)
			rows, _ := s.GetSigningKeysForRekey(ctx, tenantID)
			assert.Equal(t, []byte("sealed"), rows[0].RawEncryptedPrivateKey)
		})
	}
}

func TestSigningKeysSealedWithAReplacedDEKAreRefused(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := rekeyTenant(t, s)
	require.NoError(t, s.RewrapTenantDEK(ctx, tenantID, []byte("n1"), []byte("wrapped-2"), []byte("n2")))
	stale := signingKey("stale", "EdDSA")
	stale.SealedUnder = []byte("n1")
	fresh := signingKey("fresh", "EdDSA")
	fresh.SealedUnder = []byte("n2")
	unsaid := signingKey("unsaid", "EdDSA")

	assert.ErrorIs(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{stale}), port.ErrDEKChanged)
	assert.ErrorIs(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stale}), port.ErrDEKChanged)
	assert.ErrorIs(t, s.ReplaceStagedSigningKeys(ctx, tenantID, []model.SigningKey{stale}), port.ErrDEKChanged)
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{fresh}))
	assert.Len(t, kidsOfStored(t, s, tenantID), 3, "only the key sealed with the current DEK was stored")

	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{unsaid}), "a key that names no DEK is not checked")
}

func TestReplaceStagedSigningKeys_ReplacesTheStagedKeysAndNothingElse(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := rekeyTenant(t, s)
	at := time.Now()
	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-2", "RS256", at)}))

	require.NoError(t, s.ReplaceStagedSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("rsa-3", "RS256", at), stagedKey("ec-3", "ES256", at)}))

	assert.ElementsMatch(t, []string{"rsa-1", "ec-1", "rsa-3", "ec-3"}, kidsOfStored(t, s, tenantID), "rsa-2 was discarded; the keys that sign stay")
	active, _ := s.GetActiveSigningKeys(ctx, tenantID)
	assert.Len(t, active, 2)
}

func TestRetireDemotedSigningKeys_RetiresDemotedKeysOfOneTenantWhateverTheirAge(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID, other := rekeyTenant(t, s), rekeyTenant(t, s)
	now := time.Now()
	rotateTo(t, s, tenantID, now, signingKey("rsa-2", "RS256"))
	rotateTo(t, s, other, now, signingKey("rsa-2", "RS256"))
	require.NoError(t, s.StageSigningKeys(ctx, tenantID, []model.SigningKey{stagedKey("ec-2", "ES256", now.Add(time.Hour))}))

	retired, err := s.RetireDemotedSigningKeys(ctx, tenantID)

	require.NoError(t, err)
	assert.Equal(t, int64(1), retired)
	assert.ElementsMatch(t, []string{"rsa-2", "ec-1", "ec-2"}, kidsOfStored(t, s, tenantID), "the key that signs and the staged one stay")
	assert.Len(t, kidsOfStored(t, s, other), 3, "another tenant is not touched")
}
