package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The upstream tokens of an SSO session, in the real database. memory_idp_alias_test.go asks the same of the memory
// adapter, which stands in for this one in the service tests, so the two are held to the same questions.

func federatedFor(tn seededTenant, sessionID string) model.FederatedSession {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return model.FederatedSession{
		ID: uuid.New(), TenantUUID: tn.id, PartitionID: tn.partition, SessionID: sessionID, IdentityProviderID: tn.ssoIDP,
		UpstreamSubject: "sub-1", UpstreamAccessToken: "at", UpstreamIDToken: "idt", UpstreamRefreshToken: "rt",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
}

func TestIntegration_AFederatedSessionRoundTripsEveryField(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "fed.example.com", false)
	saved := federatedFor(tn, "session-1")
	require.NoError(t, s.SaveFederatedSession(ctx, saved))

	got, err := s.GetFederatedSessionByLocalSessionID(ctx, tn.id, tn.partition, "session-1")

	require.NoError(t, err)
	assert.Equal(t, saved.ID, got.ID)
	assert.Equal(t, tn.id, got.TenantUUID)
	assert.Equal(t, tn.partition, got.PartitionID)
	assert.Equal(t, "session-1", got.SessionID)
	assert.Equal(t, tn.ssoIDP, got.IdentityProviderID)
	assert.Equal(t, "sub-1", got.UpstreamSubject)
	assert.Equal(t, "at", got.UpstreamAccessToken)
	assert.Equal(t, "idt", got.UpstreamIDToken, "kept for the id_token_hint of a single logout")
	assert.Equal(t, "rt", got.UpstreamRefreshToken)
	assert.True(t, saved.CreatedAt.Equal(got.CreatedAt))
	assert.True(t, saved.ExpiresAt.Equal(got.ExpiresAt))
}

func TestIntegration_AFederatedSessionSavedAgainTakesTheNewTokens(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "fed.refresh.example.com", false)
	saved := federatedFor(tn, "session-1")
	require.NoError(t, s.SaveFederatedSession(ctx, saved))

	saved.UpstreamAccessToken, saved.UpstreamIDToken, saved.UpstreamRefreshToken = "at-2", "idt-2", "rt-2"
	saved.ExpiresAt = saved.ExpiresAt.Add(time.Hour)
	require.NoError(t, s.SaveFederatedSession(ctx, saved))

	got, err := s.GetFederatedSessionByLocalSessionID(ctx, tn.id, tn.partition, "session-1")
	require.NoError(t, err)
	assert.Equal(t, "at-2", got.UpstreamAccessToken)
	assert.Equal(t, "idt-2", got.UpstreamIDToken)
	assert.Equal(t, "rt-2", got.UpstreamRefreshToken)
	assert.True(t, saved.ExpiresAt.Equal(got.ExpiresAt))
}

// A sign-in again in the same browser session saves the tokens again under an ID of its own (the service allocates a new
// one each time), so a session can have several rows. The memory adapter keeps the last; the sign-out has to send the ID
// token of the sign-in that is current, and not the one of an earlier one that was stored first.
func TestIntegration_ASessionThatSignedInAgainHasTheTokensOfTheLastSignIn(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "fed.again.example.com", false)
	first := federatedFor(tn, "session-1")
	first.UpstreamIDToken, first.CreatedAt = "idt-first", first.CreatedAt.Add(-time.Minute)
	last := federatedFor(tn, "session-1")
	last.UpstreamIDToken = "idt-last"
	// The older sign-in is stored first, which is the row a query without an order returns, so only the order picks the
	// right one.
	require.NoError(t, s.SaveFederatedSession(ctx, first))
	require.NoError(t, s.SaveFederatedSession(ctx, last))

	bySession, err := s.GetFederatedSessionByLocalSessionID(ctx, tn.id, tn.partition, "session-1")
	require.NoError(t, err)
	bySubject, err := s.FindFederatedSessionByUpstreamSubject(ctx, tn.id, tn.ssoIDP, "sub-1")
	require.NoError(t, err)

	assert.Equal(t, "idt-last", bySession.UpstreamIDToken)
	assert.Equal(t, "idt-last", bySubject.UpstreamIDToken)
}

func TestIntegration_AFederatedSessionIsFoundOnlyInItsOwnTenantAndPartition(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.fed.example.com", false)
	b := seedTenant(t, s, "b.fed.example.com", false)
	require.NoError(t, s.SaveFederatedSession(ctx, federatedFor(a, "session-1")))

	_, err := s.GetFederatedSessionByLocalSessionID(ctx, b.id, b.partition, "session-1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant")
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, a.id, a.partition+1000, "session-1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another partition")
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, a.id, a.partition, "unknown")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "a miss is an error, never an empty session")
}

func TestIntegration_AFederatedSessionIsFoundByTheSubjectTheProviderNamesInASignOut(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.slo.example.com", false)
	b := seedTenant(t, s, "b.slo.example.com", false)
	require.NoError(t, s.SaveFederatedSession(ctx, federatedFor(a, "session-1")))

	got, err := s.FindFederatedSessionByUpstreamSubject(ctx, a.id, a.ssoIDP, "sub-1")
	require.NoError(t, err)
	assert.Equal(t, "session-1", got.SessionID)
	assert.Equal(t, a.id, got.TenantUUID)

	_, err = s.FindFederatedSessionByUpstreamSubject(ctx, a.id, a.ssoIDP, "nobody")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another subject")
	_, err = s.FindFederatedSessionByUpstreamSubject(ctx, a.id, a.localIDP, "sub-1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another provider")
	_, err = s.FindFederatedSessionByUpstreamSubject(ctx, b.id, a.ssoIDP, "sub-1")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant, even with the provider of this one")
}

func TestIntegration_DeletingAFederatedSessionTakesOnlyThatOne(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.del.example.com", false)
	b := seedTenant(t, s, "b.del.example.com", false)
	require.NoError(t, s.SaveFederatedSession(ctx, federatedFor(a, "one")))
	require.NoError(t, s.SaveFederatedSession(ctx, federatedFor(a, "two")))
	require.NoError(t, s.SaveFederatedSession(ctx, federatedFor(b, "one")))

	require.NoError(t, s.DeleteFederatedSession(ctx, a.id, a.partition, "one"))

	_, err := s.GetFederatedSessionByLocalSessionID(ctx, a.id, a.partition, "one")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, a.id, a.partition, "two")
	assert.NoError(t, err, "the other session of the tenant")
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, b.id, b.partition, "one")
	assert.NoError(t, err, "and the one with the same name in another tenant")
	assert.NoError(t, s.DeleteFederatedSession(ctx, a.id, a.partition, "unknown"), "deleting an unknown session is not an error")
}

func TestIntegration_PruningFederatedSessionsRemovesTheOnesThatRanOutAtTheMomentGiven(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "fed.prune.example.com", false)
	now := time.Now().UTC().Truncate(time.Microsecond)
	for name, expires := range map[string]time.Time{"live": now.Add(time.Minute), "ends-now": now, "expired": now.Add(-time.Minute)} {
		session := federatedFor(tn, name)
		session.ExpiresAt = expires
		require.NoError(t, s.SaveFederatedSession(ctx, session))
	}

	removed, err := s.PruneExpiredFederatedSessions(ctx, now)

	require.NoError(t, err)
	assert.Equal(t, int64(2), removed, "the one that ends at that very moment is gone, as in memory")
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tn.id, tn.partition, "live")
	assert.NoError(t, err)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tn.id, tn.partition, "expired")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)
}
