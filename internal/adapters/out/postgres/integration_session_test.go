package postgres

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sessionWorld is a tenant with a client that has a group, with logout URIs, and a profile.
type sessionWorld struct {
	s  *PostgresStorage
	tn seededTenant
}

func newSessionWorld(t *testing.T) sessionWorld {
	t.Helper()
	s := newIntegrationStorage(t)
	return sessionWorld{s: s, tn: seedTenant(t, s, "sessions.example.com", false)}
}

// client registers an application of the tenant with the logout URIs of its group; a disabled one is made with disabled.
func (w sessionWorld) client(t *testing.T, clientID string, disabled bool) {
	t.Helper()
	ctx := context.Background()
	group, profile := testGroupRow(w.tn.id, "g-"+clientID, false, w.tn.localIDP), testProfileRow(w.tn.id, "p-"+clientID, false)
	group.FrontChannelLogoutURI, group.BackChannelLogoutURI = "https://"+clientID+".example.com/front", "https://"+clientID+".example.com/back"
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.tn.id, group))
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.tn.id, profile))
	seedApplication(t, w.s, w.tn.id, clientID, profile.ID, group.ID, false)
	if disabled {
		app, _, _, err := w.s.GetApplicationByClientID(ctx, w.tn.id, clientID)
		require.NoError(t, err)
		app.IsEnabled = false
		require.NoError(t, w.s.UpdateApplication(ctx, w.tn.id, clientID, *app))
	}
}

func clientsOf(apps []model.Application) []string {
	ids := make([]string, 0, len(apps))
	for _, a := range apps {
		ids = append(ids, a.ClientID)
	}
	return ids
}

func TestIntegration_ASignOutIsToldWhichClientsJoinedTheSession(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	other := seedTenant(t, w.s, "other.sessions.example.com", false)
	w.client(t, "shop", false)
	w.client(t, "blog", false)
	w.client(t, "retired", true)
	session, elsewhere := uuid.NewString(), uuid.NewString()
	now := time.Now()
	for _, clientID := range []string{"shop", "blog", "retired"} {
		require.NoError(t, w.s.RecordClientSessionLink(ctx, w.tn.id, session, clientID, now))
	}
	require.NoError(t, w.s.RecordClientSessionLink(ctx, w.tn.id, session, "shop", now.Add(time.Hour)), "linking again changes nothing")
	require.NoError(t, w.s.RecordClientSessionLink(ctx, w.tn.id, elsewhere, "blog", now), "a client of another session")

	got, err := w.s.GetApplicationsLogoutContextBySession(ctx, w.tn.id, session)

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"shop", "blog"}, clientsOf(got), "the clients of the session, and not a disabled one")
	for _, app := range got {
		assert.Equal(t, "https://"+app.ClientID+".example.com/front", app.FrontChannelLogoutURI, "the logout URIs of the group of the client")
		assert.Equal(t, "https://"+app.ClientID+".example.com/back", app.BackChannelLogoutURI)
		assert.Equal(t, model.AlgRS256, app.SigningAlgorithm, "and the algorithm of its profile, which signs the logout token")
		assert.Equal(t, w.tn.id, app.TenantID)
	}

	none, err := w.s.GetApplicationsLogoutContextBySession(ctx, other.id, session)
	require.NoError(t, err)
	assert.Empty(t, none, "another tenant is told nothing of this session")
	unknown, err := w.s.GetApplicationsLogoutContextBySession(ctx, w.tn.id, uuid.NewString())
	require.NoError(t, err)
	assert.Empty(t, unknown)
}

func TestIntegration_TheLinksOfASessionLastAsLongAsTheSessionDoes(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	w.client(t, "shop", false)
	user := seedUser(t, w.s, w.tn, "alice")
	saveSession := func(id uuid.UUID, expires time.Time) {
		require.NoError(t, w.s.SaveSSOSession(ctx, model.SSOSession{
			ID: id, TenantID: w.tn.id, PartitionID: w.tn.partition, State: model.SSOSessionActive, UserProfileID: user.ID,
			AuthTime: time.Now(), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: expires, IdleExpiresAt: expires,
		}, append(id[:], id[:]...)))
	}
	live, expired := uuid.New(), uuid.New()
	saveSession(live, time.Now().Add(time.Hour))
	saveSession(expired, time.Now().Add(time.Hour))
	for _, id := range []uuid.UUID{live, expired} {
		// the client joined at the token endpoint, which consumed the authorization code: nothing but the link remains
		require.NoError(t, w.s.RecordClientSessionLink(ctx, w.tn.id, id.String(), "shop", time.Now()))
	}
	_, err := w.s.pool.Exec(ctx, `UPDATE sso_sessions SET expires_at = NOW() - interval '1 minute' WHERE id = $1::uuid`, expired)
	require.NoError(t, err)

	// the worker sweeps the sessions and then prunes, and the links go after the sessions they belong to
	_, err = w.s.SweepExpiredSSOSessions(ctx)
	require.NoError(t, err)
	require.NoError(t, w.s.PruneExpiredTokens(ctx))

	stillThere, err := w.s.GetApplicationsLogoutContextBySession(ctx, w.tn.id, live.String())
	require.NoError(t, err)
	assert.Equal(t, []string{"shop"}, clientsOf(stillThere), "a session that is still open keeps its links, so its sign-out reaches the client")
	gone, err := w.s.GetApplicationsLogoutContextBySession(ctx, w.tn.id, expired.String())
	require.NoError(t, err)
	assert.Empty(t, gone, "the links of an expired session go with it")
}

func TestIntegration_RevokingTheGrantsOfAProviderTouchesOnlyThatUserAndThatProvider(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	other := seedTenant(t, w.s, "other.sessions.example.com", false)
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
	aliceSSOCode, aliceSSOToken := code(w.tn, alice, w.tn.ssoIDP), token(w.tn, "alice-sso", alice, w.tn.ssoIDP)
	aliceLocalCode, aliceLocalToken := code(w.tn, alice, w.tn.localIDP), token(w.tn, "alice-local", alice, w.tn.localIDP)
	bobCode, bobToken := code(w.tn, bob, w.tn.ssoIDP), token(w.tn, "bob-sso", bob, w.tn.ssoIDP)
	otherCode, otherToken := code(other, alice, other.ssoIDP), token(other, "other-sso", alice, other.ssoIDP)

	require.NoError(t, w.s.RevokeProviderGrants(ctx, w.tn.id, alice, w.tn.ssoIDP))

	assert.True(t, tokenGone(aliceSSOToken), "the refresh token the user got through that provider is gone")
	assert.False(t, tokenGone(aliceLocalToken), "the one through another provider stays")
	assert.False(t, tokenGone(bobToken), "so does another user's")
	assert.False(t, tokenGone(otherToken), "and another tenant's")
	assert.True(t, codeGone(w.tn, aliceSSOCode), "the authorization code of that provider is gone")
	assert.False(t, codeGone(w.tn, aliceLocalCode), "the one of another provider stays")
	assert.False(t, codeGone(w.tn, bobCode))
	assert.False(t, codeGone(other, otherCode))

	require.NoError(t, w.s.RevokeProviderGrants(ctx, w.tn.id, alice, w.tn.ssoIDP), "revoking again is not an error")
}

func TestIntegration_ADPoPProofIsRecordedOnce(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	until := time.Now().Add(time.Minute).UTC()

	first, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	second, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	other, err := s.ConsumeDPoPProof(ctx, "jti-2", until)
	require.NoError(t, err)

	assert.True(t, first)
	assert.False(t, second, "the same jti again is a replay")
	assert.True(t, other)
}

// A record whose window closed is taken over, whether or not the pruning has run: the answer cannot depend on it.
func TestIntegration_ADPoPProofWhoseWindowClosedCanBeRecordedAgain(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	_, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(-time.Minute).UTC())
	require.NoError(t, err)

	again, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(time.Minute).UTC())
	require.NoError(t, err)
	replay, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(time.Minute).UTC())
	require.NoError(t, err)

	assert.True(t, again)
	assert.False(t, replay, "and the new record guards as the first did")
}

// The database decides: of many requests with the same proof at the same moment, exactly one is the first.
func TestIntegration_OfManyRequestsWithOneDPoPProofExactlyOneWins(t *testing.T) {
	s := newIntegrationStorage(t)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeDPoPProof(context.Background(), "jti-race", time.Now().Add(time.Minute).UTC()); err == nil && ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), winners.Load())
}
