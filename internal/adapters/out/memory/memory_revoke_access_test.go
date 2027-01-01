package memory

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ending the access of a user ends their sessions, their refresh tokens and their codes, whatever provider they came through, and
// nothing of another user or of another tenant. The Postgres adapter is asked the same in integration_revoke_access_test.go.
func TestRevokeUserAccess_EndsEverythingOfTheUserAndNothingElse(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, other, sso, local := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	alice, bob := uuid.New(), uuid.New()
	now := time.Now()
	session := func(tenantID, user uuid.UUID, secret string) {
		require.NoError(t, s.SaveSSOSession(ctx, model.SSOSession{
			ID: uuid.New(), TenantID: tenantID, State: model.SSOSessionActive, UserProfileID: user,
			CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
		}, []byte(secret)))
	}
	code := func(tenantID uuid.UUID, id string, user uuid.UUID, provider uuid.UUID) {
		require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: id, TenantID: tenantID, Subject: user.String(), IdentityProviderID: provider}))
	}
	token := func(tenantID uuid.UUID, id string, user uuid.UUID, provider uuid.UUID) {
		require.NoError(t, s.SaveRefreshToken(ctx, model.RefreshToken{TokenID: id, TenantID: tenantID, Subject: user.String(), IdentityProviderID: provider}))
	}
	session(tenant, alice, "alice-session")
	session(tenant, bob, "bob-session")
	session(other, alice, "other-session")
	code(tenant, "alice-sso", alice, sso)
	code(tenant, "alice-local", alice, local)
	code(tenant, "bob-sso", bob, sso)
	code(other, "other-sso", alice, sso)
	token(tenant, "t-alice-sso", alice, sso)
	token(tenant, "t-alice-local", alice, local)
	token(tenant, "t-bob-sso", bob, sso)
	token(other, "t-other-sso", alice, sso)

	require.NoError(t, s.RevokeUserAccess(ctx, tenant, alice))

	live := func(tenantID uuid.UUID, secret string) bool {
		got, err := s.GetLiveSSOSession(ctx, tenantID, []byte(secret), now)
		return err == nil && got != nil
	}
	tokenExists := func(id string) bool { _, err := s.GetRefreshToken(ctx, id); return err == nil }
	codeExists := func(id string) bool { _, ok := s.sessions[id]; return ok }
	assert.False(t, live(tenant, "alice-session"), "the browser session is gone")
	assert.False(t, codeExists("alice-sso") || codeExists("alice-local"), "every code of the user is gone, whatever provider it came through")
	assert.False(t, tokenExists("t-alice-sso") || tokenExists("t-alice-local"), "and every refresh token")
	assert.True(t, live(tenant, "bob-session"), "another user's session stays")
	assert.True(t, live(other, "other-session"), "and another tenant's")
	assert.True(t, codeExists("bob-sso") && codeExists("other-sso"))
	assert.True(t, tokenExists("t-bob-sso") && tokenExists("t-other-sso"))

	require.NoError(t, s.RevokeUserAccess(ctx, tenant, alice), "ending it again is not an error")
}
