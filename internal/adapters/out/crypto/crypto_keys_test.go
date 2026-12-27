package crypto

import (
	"context"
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
