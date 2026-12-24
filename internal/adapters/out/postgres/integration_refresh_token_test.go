package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func storedRefreshToken(tn seededTenant, id string) model.RefreshToken {
	return model.RefreshToken{
		TokenID: id, TenantID: tn.id, ClientID: "client", Subject: "user-1", Scopes: []string{"openid", "offline_access"},
		TokenFamilyID: "family-" + id, ExpiresAt: time.Now().Add(time.Hour).UTC(), SessionID: "session-1",
		PartitionAlias: "default", ACR: "aal2", AMR: []string{"pwd", "otp"}, Audiences: []string{"client", "https://api.example.com"},
		ConfirmationJKT: "thumbprint",
	}
}

// What the next access token is built from is stored with the refresh token and comes back unchanged.
func TestIntegration_ARefreshTokenKeepsTheClaimsOfItsAccessToken(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "refresh.example.com", false)
	want := storedRefreshToken(tn, "rt-1")
	require.NoError(t, s.SaveRefreshToken(ctx, want))

	got, err := s.GetRefreshToken(ctx, "rt-1")

	require.NoError(t, err)
	assert.Equal(t, want.PartitionAlias, got.PartitionAlias)
	assert.Equal(t, want.ACR, got.ACR)
	assert.Equal(t, want.AMR, got.AMR)
	assert.Equal(t, want.Audiences, got.Audiences)
	assert.Equal(t, want.ConfirmationJKT, got.ConfirmationJKT)
	assert.True(t, got.Complete())
}

// A token without audiences or assurance lists must not be sent to the database as NULL: the columns do not allow it.
func TestIntegration_ARefreshTokenWithEmptyListsIsStored(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "emptylists.example.com", false)
	token := storedRefreshToken(tn, "rt-empty")
	token.AMR, token.Audiences = nil, nil

	require.NoError(t, s.SaveRefreshToken(ctx, token))

	got, err := s.GetRefreshToken(ctx, "rt-empty")
	require.NoError(t, err)
	assert.Empty(t, got.AMR)
	assert.False(t, got.Complete(), "and it is not a token new tokens can be built from")
}

// The database decides who uses a token: of many requests that present the same token at the same moment, one updates the
// row and the others are told they were too late.
func TestIntegration_OnlyOneOfSeveralRequestsUsesARefreshToken(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "usedonce.example.com", false)
	require.NoError(t, s.SaveRefreshToken(ctx, storedRefreshToken(tn, "rt-race")))

	const requests = 16
	claimed := make([]bool, requests)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			claimed[i], err = s.MarkRefreshTokenUsed(ctx, "rt-race")
			assert.NoError(t, err)
		}()
	}
	wg.Wait()

	winners := 0
	for _, c := range claimed {
		if c {
			winners++
		}
	}
	assert.Equal(t, 1, winners)
	got, err := s.GetRefreshToken(ctx, "rt-race")
	require.NoError(t, err)
	assert.True(t, got.IsUsed)
}

func TestIntegration_AnUnknownRefreshTokenIsNotFoundAndNotUsed(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	seedTenant(t, s, "unknown.example.com", false)

	_, err := s.GetRefreshToken(ctx, "nope")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)
	claimed, err := s.MarkRefreshTokenUsed(ctx, "nope")
	assert.NoError(t, err)
	assert.False(t, claimed, "a token that is not there was not used by this call")
}

// Revoking a family removes the token that was used and the one that replaced it.
func TestIntegration_RevokingAFamilyRemovesAllItsTokens(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "family.example.com", false)
	parent, child, other := storedRefreshToken(tn, "rt-parent"), storedRefreshToken(tn, "rt-child"), storedRefreshToken(tn, "rt-other")
	child.TokenFamilyID = parent.TokenFamilyID
	for _, token := range []model.RefreshToken{parent, child, other} {
		require.NoError(t, s.SaveRefreshToken(ctx, token))
	}

	require.NoError(t, s.RevokeRefreshTokenFamily(ctx, parent.TokenFamilyID))

	_, err := s.GetRefreshToken(ctx, "rt-child")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetRefreshToken(ctx, "rt-other")
	assert.NoError(t, err, "another family is untouched")
}
