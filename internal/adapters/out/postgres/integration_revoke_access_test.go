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

// Ending the access of a user ends their browser sessions, their refresh tokens and their unexchanged codes, whatever provider they
// came through, and nothing of another user or of another tenant. The memory adapter is asked the same in memory_revoke_access_test.go.
func TestIntegration_RevokingTheAccessOfAUserEndsEverythingOfTheUserAndNothingElse(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	other := seedTenant(t, w.s, "other.revoke.example.com", false)
	alice, bob := seedUser(t, w.s, w.tn, "alice"), seedUser(t, w.s, w.tn, "bob")
	otherAlice := seedUser(t, w.s, other, "alice")

	session := func(tn seededTenant, user model.UserProfile) uuid.UUID {
		id := uuid.New()
		require.NoError(t, w.s.SaveSSOSession(ctx, model.SSOSession{
			ID: id, TenantID: tn.id, PartitionID: tn.partition, State: model.SSOSessionActive, UserProfileID: user.ID,
			AuthTime: time.Now(), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), IdleExpiresAt: time.Now().Add(time.Hour),
		}, append(id[:], id[:]...)))
		return id
	}
	code := func(tn seededTenant, user model.UserProfile, provider uuid.UUID) string {
		c := model.AuthorizationCodeSession{
			Code: uuid.NewString(), TenantID: tn.id, ClientID: "shop", Subject: user.ID.String(), Scopes: []string{"openid"},
			RedirectURI: "https://a.example.com/cb", ExpiresAt: time.Now().Add(time.Hour), IdentityProviderID: provider,
		}
		require.NoError(t, w.s.SaveAuthSession(ctx, c))
		return c.Code
	}
	token := func(tn seededTenant, id string, user model.UserProfile, provider uuid.UUID) string {
		rt := storedRefreshToken(tn, id)
		rt.Subject, rt.IdentityProviderID = user.ID.String(), provider
		require.NoError(t, w.s.SaveRefreshToken(ctx, rt))
		return id
	}
	sessionLive := func(tn seededTenant, id uuid.UUID) bool {
		got, err := w.s.GetLiveSSOSession(ctx, tn.id, append(id[:], id[:]...), time.Now())
		return err == nil && got != nil
	}
	codeGone := func(tn seededTenant, c string) bool {
		_, err := w.s.GetAndConsumeAuthSession(ctx, tn.id, c)
		return err != nil
	}
	tokenGone := func(id string) bool {
		_, err := w.s.GetRefreshToken(ctx, id)
		return err != nil
	}
	aliceSession, bobSession, otherSession := session(w.tn, alice), session(w.tn, bob), session(other, otherAlice)
	aliceSSOCode, aliceLocalCode := code(w.tn, alice, w.tn.ssoIDP), code(w.tn, alice, w.tn.localIDP)
	bobCode, otherCode := code(w.tn, bob, w.tn.ssoIDP), code(other, otherAlice, other.ssoIDP)
	aliceSSOToken, aliceLocalToken := token(w.tn, "alice-sso", alice, w.tn.ssoIDP), token(w.tn, "alice-local", alice, w.tn.localIDP)
	bobToken, otherToken := token(w.tn, "bob-sso", bob, w.tn.ssoIDP), token(other, "other-sso", otherAlice, other.ssoIDP)

	require.NoError(t, w.s.RevokeUserAccess(ctx, w.tn.id, alice.ID))

	assert.False(t, sessionLive(w.tn, aliceSession), "the browser session of the user is gone")
	assert.True(t, codeGone(w.tn, aliceSSOCode) && codeGone(w.tn, aliceLocalCode), "every code, whatever provider it came through")
	assert.True(t, tokenGone(aliceSSOToken) && tokenGone(aliceLocalToken), "and every refresh token")
	assert.True(t, sessionLive(w.tn, bobSession), "another user's session stays")
	assert.True(t, sessionLive(other, otherSession), "and another tenant's")
	assert.False(t, codeGone(w.tn, bobCode) || codeGone(other, otherCode))
	assert.False(t, tokenGone(bobToken) || tokenGone(otherToken))

	require.NoError(t, w.s.RevokeUserAccess(ctx, w.tn.id, alice.ID), "ending it again is not an error")
}
