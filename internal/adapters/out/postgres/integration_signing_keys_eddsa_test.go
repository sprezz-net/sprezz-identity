package postgres

import (
	"context"
	"net/http"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
