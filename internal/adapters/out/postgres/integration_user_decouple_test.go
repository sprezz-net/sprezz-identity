package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Removing a sign-in method is two writes, the link and what the user was granted through it, and the service makes them
// one step with InTransaction. That only holds if both writes go through the handle of the transaction.

func TestIntegration_ADecoupleThatFailsLaterLeavesTheLinkAndTheGrantsAlone(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.ssoIDP, "alice-corp")
	w.couple(t, alice, w.tn.localIDP, "alice-local")
	rt := storedRefreshToken(w.tn, "rt-corp")
	rt.Subject, rt.IdentityProviderID = alice.ID.String(), w.tn.ssoIDP
	require.NoError(t, w.s.SaveRefreshToken(ctx, rt))

	err := w.s.InTransaction(ctx, func(repo port.Storage) error {
		require.NoError(t, repo.(port.AdminStorage).DecoupleIdentity(ctx, alice.ID, w.tn.ssoIDP))
		require.NoError(t, repo.RevokeProviderGrants(ctx, w.tn.id, alice.ID.String(), w.tn.ssoIDP))
		return errDeliveryFailed
	})

	require.ErrorIs(t, err, errDeliveryFailed)
	links, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.Len(t, links, 2, "the link is back")
	_, err = w.s.GetRefreshToken(ctx, "rt-corp")
	assert.NoError(t, err, "and so is the refresh token")
}

func TestIntegration_ADecoupleThatSucceedsRemovesTheLinkAndTheGrantsTogether(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.ssoIDP, "alice-corp")
	w.couple(t, alice, w.tn.localIDP, "alice-local")
	code := model.AuthorizationCodeSession{
		Code: "code-corp", TenantID: w.tn.id, ClientID: "shop", Subject: alice.ID.String(), Scopes: []string{"openid"},
		RedirectURI: "https://a.example.com/cb", ExpiresAt: time.Now().Add(time.Hour), IdentityProviderID: w.tn.ssoIDP,
	}
	require.NoError(t, w.s.SaveAuthSession(ctx, code))

	err := w.s.InTransaction(ctx, func(repo port.Storage) error {
		if err := repo.(port.AdminStorage).DecoupleIdentity(ctx, alice.ID, w.tn.ssoIDP); err != nil {
			return err
		}
		return repo.RevokeProviderGrants(ctx, w.tn.id, alice.ID.String(), w.tn.ssoIDP)
	})

	require.NoError(t, err)
	links, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, links, 1)
	assert.Equal(t, w.tn.localIDP, links[0].IdentityProviderID)
	_, err = w.s.GetAndConsumeAuthSession(ctx, w.tn.id, "code-corp")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "the code of the removed provider is gone")
}
