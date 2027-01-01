package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Removing a provider deletes what every user was granted through it, and nothing that came through another provider or belongs to
// another tenant. The memory adapter is asked the same in memory_revoke_access_test.go.
func TestIntegration_RevokingTheGrantsOfAWholeProviderTakesEveryUsersAndOnlyThatProvidersGrants(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	other := seedTenant(t, w.s, "other.provider.example.com", false)
	const alice, bob = "alice-subject", "bob-subject"

	code := func(tenant seededTenant, subject string, provider uuid.UUID) string {
		c := model.AuthorizationCodeSession{
			Code: uuid.NewString(), TenantID: tenant.id, ClientID: "shop", Subject: subject, Scopes: []string{"openid"},
			RedirectURI: "https://a.example.com/cb", ExpiresAt: time.Now().Add(time.Hour), IdentityProviderID: provider,
		}
		require.NoError(t, w.s.SaveAuthSession(ctx, c))
		return c.Code
	}
	token := func(tenant seededTenant, id, subject string, provider uuid.UUID) string {
		rt := storedRefreshToken(tenant, id)
		rt.Subject, rt.IdentityProviderID = subject, provider
		require.NoError(t, w.s.SaveRefreshToken(ctx, rt))
		return id
	}
	codeGone := func(tenant seededTenant, c string) bool {
		_, err := w.s.GetAndConsumeAuthSession(ctx, tenant.id, c)
		return err != nil
	}
	tokenGone := func(id string) bool {
		_, err := w.s.GetRefreshToken(ctx, id)
		return err != nil
	}
	aliceCode, bobCode := code(w.tn, alice, w.tn.ssoIDP), code(w.tn, bob, w.tn.ssoIDP)
	localCode, otherCode := code(w.tn, alice, w.tn.localIDP), code(other, alice, other.ssoIDP)
	aliceToken, bobToken := token(w.tn, "alice-sso", alice, w.tn.ssoIDP), token(w.tn, "bob-sso", bob, w.tn.ssoIDP)
	localToken, otherToken := token(w.tn, "alice-local", alice, w.tn.localIDP), token(other, "other-sso", alice, other.ssoIDP)

	require.NoError(t, w.s.RevokeIdentityProviderGrants(ctx, w.tn.id, w.tn.ssoIDP))

	assert.True(t, tokenGone(aliceToken) && tokenGone(bobToken), "the refresh tokens of every user of the provider are gone")
	assert.True(t, codeGone(w.tn, aliceCode) && codeGone(w.tn, bobCode), "and their unexchanged codes")
	assert.False(t, tokenGone(localToken) || codeGone(w.tn, localCode), "what came through another provider stays")
	assert.False(t, tokenGone(otherToken) || codeGone(other, otherCode), "and so does another tenant's")

	require.NoError(t, w.s.RevokeIdentityProviderGrants(ctx, w.tn.id, w.tn.ssoIDP), "revoking again is not an error")
}
