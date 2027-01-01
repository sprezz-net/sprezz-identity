package memory

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The memory adapter stands in for Postgres in the tests of the OAuth flows, so the short-lived records of a flow have to
// be used up, scoped to their tenant and swept as they are there. integration_session_test.go asks the same of Postgres.

func sessionClock() time.Time { return time.Now() }

func TestSession_AnAuthorizationCodeIsUsedOnceAndOnlyByItsTenant(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, other, provider := uuid.New(), uuid.New(), uuid.New()
	require.NoError(t, s.CreateTenant(ctx, model.Tenant{ID: tenant, Domain: "codes.example.com", IsActive: true}))
	partitions, err := s.GetPartitions(ctx, tenant)
	require.NoError(t, err)
	require.NoError(t, s.CreateIdentityProvider(ctx, tenant, model.IdentityProvider{ID: provider, TenantID: tenant, IDPType: model.OpenIDConnectIDPType, Alias: "corp", Enabled: true, PartitionID: partitions[0].ID}))
	save := func(code string) {
		require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: code, TenantID: tenant, ClientID: "shop", Subject: "alice", IdentityProviderID: provider}))
	}
	save("code-1")

	_, err = s.GetAndConsumeAuthSession(ctx, other, "code-1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant cannot use the code")
	got, err := s.GetAndConsumeAuthSession(ctx, tenant, "code-1")
	require.NoError(t, err, "and the failed attempt of the other tenant did not spend it")
	assert.Equal(t, "alice", got.Subject)
	_, err = s.GetAndConsumeAuthSession(ctx, tenant, "code-1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "a code is used once")
	_, err = s.GetAndConsumeAuthSession(ctx, tenant, "never-issued")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)

	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	save("code-2")
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.GetAndConsumeAuthSession(ctx, tenant, "code-2"); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, wins, "of twelve requests with the same code exactly one gets it")
}

func TestSession_AnInteractionAndAPushedRequestAreUsedOnceAndOnlyByTheirTenant(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, other := uuid.New(), uuid.New()
	flow := model.InteractionSession{ID: uuid.New(), TenantID: tenant, ClientID: "shop", State: "s"}
	require.NoError(t, s.SaveInteractionSession(ctx, flow))
	require.NoError(t, s.SavePAR(ctx, model.PushedAuthorizationRequest{RequestURI: "urn:par:1", TenantID: tenant, ClientID: "shop"}))

	_, err := s.GetInteractionSession(ctx, other, flow.ID)
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound, "another tenant does not see the flow")
	read, err := s.GetInteractionSession(ctx, tenant, flow.ID)
	require.NoError(t, err)
	assert.Equal(t, "s", read.State)
	_, err = s.GetAndConsumeInteractionSession(ctx, other, flow.ID)
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound)
	_, err = s.GetAndConsumeInteractionSession(ctx, tenant, flow.ID)
	require.NoError(t, err, "reading does not spend the flow, and a failed attempt of another tenant does not either")
	_, err = s.GetAndConsumeInteractionSession(ctx, tenant, flow.ID)
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound, "a flow is used once")

	_, err = s.GetAndConsumePAR(ctx, other, "urn:par:1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant cannot use the pushed request")
	got, err := s.GetAndConsumePAR(ctx, tenant, "urn:par:1")
	require.NoError(t, err)
	assert.Equal(t, "shop", got.ClientID)
	_, err = s.GetAndConsumePAR(ctx, tenant, "urn:par:1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "a pushed request is used once")
}

func TestSession_ARevokedTokenIsRevokedUntilItWouldHaveExpired(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	require.NoError(t, s.RevokeToken(ctx, "jti-live", sessionClock().Add(time.Hour)))
	require.NoError(t, s.RevokeToken(ctx, "jti-old", sessionClock().Add(-time.Hour)))

	live, err := s.IsTokenRevoked(ctx, "jti-live")
	require.NoError(t, err)
	assert.True(t, live)
	old, err := s.IsTokenRevoked(ctx, "jti-old")
	require.NoError(t, err)
	assert.False(t, old, "a token that has expired anyway is no longer listed")
	unknown, err := s.IsTokenRevoked(ctx, "jti-unknown")
	require.NoError(t, err)
	assert.False(t, unknown)
}

func TestSession_RevokingATokenAgainNeverShortensTheRevocation(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	require.NoError(t, s.RevokeToken(ctx, "jti", sessionClock().Add(time.Hour)))
	require.NoError(t, s.RevokeToken(ctx, "jti", sessionClock().Add(-time.Hour)))
	revoked, err := s.IsTokenRevoked(ctx, "jti")
	require.NoError(t, err)
	assert.True(t, revoked, "a revoked token is not freed by revoking it again")

	require.NoError(t, s.RevokeToken(ctx, "jti-short", sessionClock().Add(-time.Hour)))
	require.NoError(t, s.RevokeToken(ctx, "jti-short", sessionClock().Add(time.Hour)))
	extended, err := s.IsTokenRevoked(ctx, "jti-short")
	require.NoError(t, err)
	assert.True(t, extended, "and a later expiry extends it")
}

// registerClient makes an application with a group and a profile that carry logout URIs; disabled leaves it off.
func registerClient(t *testing.T, s *Storage, tenant uuid.UUID, clientID string, disabled bool) {
	t.Helper()
	ctx := context.Background()
	group := model.ApplicationGroup{ID: uuid.New(), TenantID: tenant, GroupName: "g-" + clientID, IsEnabled: true,
		FrontChannelLogoutURI: "https://" + clientID + ".example.com/front", BackChannelLogoutURI: "https://" + clientID + ".example.com/back"}
	profile := model.ApplicationProfile{ID: uuid.New(), TenantID: tenant, ProfileName: "p-" + clientID, IsEnabled: true, SigningAlgorithm: model.AlgES256}
	require.NoError(t, s.CreateApplicationGroup(ctx, tenant, group))
	require.NoError(t, s.CreateApplicationProfile(ctx, tenant, profile))
	require.NoError(t, s.CreateApplication(ctx, tenant, model.Application{ID: uuid.New(), TenantID: tenant, ProfileID: profile.ID, GroupID: group.ID, ClientID: clientID, ApplicationName: clientID, IsEnabled: !disabled}))
}

func clientIDs(apps []model.Application) []string {
	ids := make([]string, 0, len(apps))
	for _, a := range apps {
		ids = append(ids, a.ClientID)
	}
	return ids
}

func TestSession_ASignOutIsToldWhichClientsJoinedTheSession(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, other := uuid.New(), uuid.New()
	registerClient(t, s, tenant, "shop", false)
	registerClient(t, s, tenant, "blog", false)
	registerClient(t, s, tenant, "retired", true)
	session, elsewhere := uuid.NewString(), uuid.NewString()
	for _, clientID := range []string{"shop", "blog", "retired"} {
		require.NoError(t, s.RecordClientSessionLink(ctx, tenant, session, clientID, sessionClock()))
	}
	require.NoError(t, s.RecordClientSessionLink(ctx, tenant, session, "shop", sessionClock().Add(time.Hour)), "linking again changes nothing")
	require.NoError(t, s.RecordClientSessionLink(ctx, tenant, elsewhere, "blog", sessionClock()))

	got, err := s.GetApplicationsLogoutContextBySession(ctx, tenant, session)

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"shop", "blog"}, clientIDs(got), "the clients of the session, and not a disabled one")
	for _, app := range got {
		assert.Equal(t, "https://"+app.ClientID+".example.com/front", app.FrontChannelLogoutURI)
		assert.Equal(t, "https://"+app.ClientID+".example.com/back", app.BackChannelLogoutURI)
		assert.Equal(t, model.AlgES256, app.SigningAlgorithm, "the algorithm of the profile, which signs the logout token")
	}
	none, err := s.GetApplicationsLogoutContextBySession(ctx, other, session)
	require.NoError(t, err)
	assert.Empty(t, none, "another tenant is told nothing of this session")
	unknown, err := s.GetApplicationsLogoutContextBySession(ctx, tenant, uuid.NewString())
	require.NoError(t, err)
	assert.Empty(t, unknown)
}

func TestSession_TheLinksOfASessionLastAsLongAsTheSessionDoes(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, user := uuid.New(), uuid.New()
	registerClient(t, s, tenant, "shop", false)
	live, expired := uuid.New(), uuid.New()
	for id, expires := range map[uuid.UUID]time.Time{live: sessionClock().Add(time.Hour), expired: sessionClock().Add(-time.Minute)} {
		require.NoError(t, s.SaveSSOSession(ctx, model.SSOSession{ID: id, TenantID: tenant, State: model.SSOSessionActive, UserProfileID: user, ExpiresAt: expires, IdleExpiresAt: expires}, id[:]))
		require.NoError(t, s.RecordClientSessionLink(ctx, tenant, id.String(), "shop", sessionClock()))
	}

	// the worker sweeps the sessions and then prunes, and the links go after the sessions they belong to
	_, err := s.SweepExpiredSSOSessions(ctx)
	require.NoError(t, err)
	require.NoError(t, s.PruneExpiredTokens(ctx))

	stillThere, err := s.GetApplicationsLogoutContextBySession(ctx, tenant, live.String())
	require.NoError(t, err)
	assert.Equal(t, []string{"shop"}, clientIDs(stillThere), "a session that is still open keeps its links, so its sign-out reaches the client")
	gone, err := s.GetApplicationsLogoutContextBySession(ctx, tenant, expired.String())
	require.NoError(t, err)
	assert.Empty(t, gone, "the links of an expired session go with it")
}

func TestSession_RevokingTheGrantsOfAProviderTouchesOnlyThatUserAndThatProvider(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, other, sso, local := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	code := func(tenantID uuid.UUID, id, subject string, provider uuid.UUID) {
		require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: id, TenantID: tenantID, Subject: subject, IdentityProviderID: provider}))
	}
	token := func(tenantID uuid.UUID, id, subject string, provider uuid.UUID) {
		require.NoError(t, s.SaveRefreshToken(ctx, model.RefreshToken{TokenID: id, TenantID: tenantID, Subject: subject, IdentityProviderID: provider}))
	}
	code(tenant, "alice-sso", "alice", sso)
	code(tenant, "alice-local", "alice", local)
	code(tenant, "bob-sso", "bob", sso)
	code(other, "other-sso", "alice", sso)
	token(tenant, "t-alice-sso", "alice", sso)
	token(tenant, "t-alice-local", "alice", local)
	token(tenant, "t-bob-sso", "bob", sso)
	token(other, "t-other-sso", "alice", sso)

	require.NoError(t, s.RevokeProviderGrants(ctx, tenant, "alice", sso))

	exists := func(id string) bool { _, ok := s.sessions[id]; return ok }
	tokenExists := func(id string) bool { _, err := s.GetRefreshToken(ctx, id); return err == nil }
	assert.False(t, exists("alice-sso"), "the code the user got through that provider is gone")
	assert.False(t, tokenExists("t-alice-sso"), "and the refresh token")
	for _, kept := range []string{"alice-local", "bob-sso", "other-sso"} {
		assert.True(t, exists(kept), "%s stays: another provider, another user or another tenant", kept)
	}
	for _, kept := range []string{"t-alice-local", "t-bob-sso", "t-other-sso"} {
		assert.True(t, tokenExists(kept), "%s stays", kept)
	}
}

func TestSession_PruningRemovesWhatHasExpiredAndOnlyThat(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant := uuid.New()
	now := sessionClock()
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	require.NoError(t, s.RevokeToken(ctx, "old", past))
	require.NoError(t, s.RevokeToken(ctx, "new", future))
	require.NoError(t, s.SavePAR(ctx, model.PushedAuthorizationRequest{RequestURI: "par-old", TenantID: tenant, ExpiresAt: past}))
	require.NoError(t, s.SavePAR(ctx, model.PushedAuthorizationRequest{RequestURI: "par-new", TenantID: tenant, ExpiresAt: future}))
	fresh, err := s.ConsumeDPoPProof(ctx, "jti-new", future)
	require.NoError(t, err)
	require.True(t, fresh)
	_, err = s.ConsumeDPoPProof(ctx, "jti-old", past)
	require.NoError(t, err)
	require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: "code-old", TenantID: tenant, ExpiresAt: past}))
	require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: "code-new", TenantID: tenant, ExpiresAt: future}))
	oldFlow, newFlow := uuid.New(), uuid.New()
	require.NoError(t, s.SaveInteractionSession(ctx, model.InteractionSession{ID: oldFlow, TenantID: tenant, ExpiresAt: past}))
	require.NoError(t, s.SaveInteractionSession(ctx, model.InteractionSession{ID: newFlow, TenantID: tenant, ExpiresAt: future}))

	require.NoError(t, s.PruneExpiredTokens(ctx))
	require.NoError(t, s.PruneExpiredAuthSessions(ctx, now))
	require.NoError(t, s.PruneExpiredInteractionSessions(ctx, now))

	revoked, _ := s.IsTokenRevoked(ctx, "new")
	assert.True(t, revoked, "a token whose revocation is still in force stays listed")
	assert.NotContains(t, s.revokedTokens, "old")
	assert.NotContains(t, s.parSessions, "par-old")
	assert.Contains(t, s.parSessions, "par-new")
	assert.NotContains(t, s.dpopProofs, "jti-old")
	assert.Contains(t, s.dpopProofs, "jti-new")
	assert.NotContains(t, s.sessions, "code-old")
	assert.Contains(t, s.sessions, "code-new")
	assert.NotContains(t, s.interactionSessions, oldFlow)
	assert.Contains(t, s.interactionSessions, newFlow)
}

func TestSession_PruningTheRevokedTokensTakesTheClockItIsGiven(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	soon := sessionClock().Add(time.Minute)
	require.NoError(t, s.RevokeToken(ctx, "jti", soon))

	require.NoError(t, s.PruneExpiredRevokedTokens(ctx, soon.Add(-time.Second)))
	assert.Contains(t, s.revokedTokens, "jti", "before its time the listing stays")
	require.NoError(t, s.PruneExpiredRevokedTokens(ctx, soon.Add(time.Second)))
	assert.NotContains(t, s.revokedTokens, "jti", "after it, it goes")
}

func TestSession_PurgingATenantEndsEverythingItsUsersHold(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant, other, user := uuid.New(), uuid.New(), uuid.New()
	for _, tn := range []uuid.UUID{tenant, other} {
		require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: "code-" + tn.String(), TenantID: tn}))
		require.NoError(t, s.SaveRefreshToken(ctx, model.RefreshToken{TokenID: "rt-" + tn.String(), TenantID: tn}))
		id := uuid.New()
		require.NoError(t, s.SaveSSOSession(ctx, model.SSOSession{ID: id, TenantID: tn, State: model.SSOSessionActive, UserProfileID: user, ExpiresAt: sessionClock().Add(time.Hour), IdleExpiresAt: sessionClock().Add(time.Hour)}, id[:]))
	}

	require.NoError(t, s.PurgeTenantSessionsAndTokens(ctx, tenant))

	assert.NotContains(t, s.sessions, "code-"+tenant.String())
	assert.NotContains(t, s.refreshTokens, "rt-"+tenant.String())
	for _, session := range s.ssoSessions {
		assert.NotEqual(t, tenant, session.TenantID, "no browser session of the tenant is left")
	}
	assert.Contains(t, s.sessions, "code-"+other.String(), "another tenant is not touched")
	assert.Contains(t, s.refreshTokens, "rt-"+other.String())
	assert.Len(t, s.ssoSessions, 1)
}

func TestMemory_ADPoPProofIsRecordedOnce(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	until := time.Now().Add(time.Minute)

	first, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	second, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	other, err := s.ConsumeDPoPProof(ctx, "jti-2", until)
	require.NoError(t, err)

	assert.True(t, first)
	assert.False(t, second, "the same jti again is a replay")
	assert.True(t, other, "another jti is not")
}

// Once the window of a proof has closed its jti may be recorded again; the record does not outlive its use.
func TestMemory_ADPoPProofWhoseWindowClosedCanBeRecordedAgain(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	_, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(-time.Second))
	require.NoError(t, err)

	again, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(time.Minute))

	require.NoError(t, err)
	assert.True(t, again)
}

func TestMemory_OfManyRequestsWithOneDPoPProofExactlyOneWins(t *testing.T) {
	s := NewStorage("production")
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeDPoPProof(context.Background(), "jti-race", time.Now().Add(time.Minute)); err == nil && ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), winners.Load())
}
