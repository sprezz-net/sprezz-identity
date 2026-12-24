package memory

import (
	"context"
	"testing"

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

// A rotation demotes the active keys, which keep verifying, and stores the new ones as the active keys.
func TestRotateSigningKeys_KeepsTheOldKeysForVerification(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.InsertSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-1", "RS256"), signingKey("ec-1", "ES256")}))

	require.NoError(t, s.RotateSigningKeys(ctx, tenantID, []model.SigningKey{signingKey("rsa-2", "RS256"), signingKey("ec-2", "ES256")}))

	active, err := s.GetActiveSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	var kids []string
	for _, k := range active {
		kids = append(kids, k.Kid)
	}
	assert.ElementsMatch(t, []string{"rsa-2", "ec-2"}, kids, "only the new keys sign")
	verification, err := s.GetActiveVerificationKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, verification, 4, "the old keys still verify")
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
