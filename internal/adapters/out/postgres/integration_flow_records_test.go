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

// The short-lived records of an OAuth flow, in the real database: a revoked token, a pushed authorization request, an
// interaction. memory_session_test.go asks the same of the memory adapter, which stands in for this one in the service
// tests. Their lifetimes are judged by the clock of the database, so the times here are an hour away from now.

func TestIntegration_ARevokedTokenIsRevokedUntilItWouldHaveExpired(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	require.NoError(t, s.RevokeToken(ctx, "jti-live", time.Now().Add(time.Hour)))
	require.NoError(t, s.RevokeToken(ctx, "jti-old", time.Now().Add(-time.Hour)))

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

func TestIntegration_RevokingATokenAgainNeverShortensTheRevocation(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	require.NoError(t, s.RevokeToken(ctx, "jti", time.Now().Add(time.Hour)))

	require.NoError(t, s.RevokeToken(ctx, "jti", time.Now().Add(-time.Hour)), "a second revocation is not an error")

	revoked, err := s.IsTokenRevoked(ctx, "jti")
	require.NoError(t, err)
	assert.True(t, revoked, "and it does not shorten the first: a revoked token is not freed by revoking it again")

	require.NoError(t, s.RevokeToken(ctx, "jti-short", time.Now().Add(-time.Hour)))
	require.NoError(t, s.RevokeToken(ctx, "jti-short", time.Now().Add(time.Hour)))
	extended, err := s.IsTokenRevoked(ctx, "jti-short")
	require.NoError(t, err)
	assert.True(t, extended, "and a later expiry extends it, in either order")
}

func TestIntegration_APushedRequestIsUsedOnceAndOnlyByItsTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.par.example.com", false)
	b := seedTenant(t, s, "b.par.example.com", false)
	request := model.PushedAuthorizationRequest{
		RequestURI: "urn:ietf:params:oauth:request_uri:1", TenantID: a.id, ClientID: "shop", RedirectURI: "https://shop.example.com/cb",
		CodeChallenge: "challenge", ChallengeMethod: "S256", Scopes: []string{"openid", "email"}, State: "state-1", Nonce: "nonce-1",
		IDPHint: "corp", ACRValues: "aal2", ExpiresAt: time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond),
	}
	require.NoError(t, s.SavePAR(ctx, request))

	_, err := s.GetAndConsumePAR(ctx, b.id, request.RequestURI)
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant cannot use the pushed request, and does not spend it")

	got, err := s.GetAndConsumePAR(ctx, a.id, request.RequestURI)
	require.NoError(t, err)
	assert.Equal(t, request.RequestURI, got.RequestURI)
	assert.Equal(t, a.id, got.TenantID)
	assert.Equal(t, "shop", got.ClientID)
	assert.Equal(t, request.RedirectURI, got.RedirectURI)
	assert.Equal(t, "challenge", got.CodeChallenge)
	assert.Equal(t, "S256", got.ChallengeMethod)
	assert.Equal(t, []string{"openid", "email"}, got.Scopes)
	assert.Equal(t, "state-1", got.State)
	assert.Equal(t, "nonce-1", got.Nonce)
	assert.Equal(t, "corp", got.IDPHint)
	assert.Equal(t, "aal2", got.ACRValues)
	assert.True(t, request.ExpiresAt.Equal(got.ExpiresAt))

	_, err = s.GetAndConsumePAR(ctx, a.id, request.RequestURI)
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "a pushed request is used once")
	_, err = s.GetAndConsumePAR(ctx, a.id, "urn:unknown")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)
}

func TestIntegration_PruningRemovesWhatHasExpiredAndOnlyThat(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "prune.records.example.com", false)
	past, future := time.Now().Add(-time.Hour).UTC(), time.Now().Add(time.Hour).UTC()

	require.NoError(t, s.RevokeToken(ctx, "old", past))
	require.NoError(t, s.RevokeToken(ctx, "new", future))
	require.NoError(t, s.SavePAR(ctx, model.PushedAuthorizationRequest{RequestURI: "par-old", TenantID: tn.id, ExpiresAt: past}))
	require.NoError(t, s.SavePAR(ctx, model.PushedAuthorizationRequest{RequestURI: "par-new", TenantID: tn.id, ExpiresAt: future}))
	fresh, err := s.ConsumeDPoPProof(ctx, "jti-new", future)
	require.NoError(t, err)
	require.True(t, fresh)
	_, err = s.ConsumeDPoPProof(ctx, "jti-old", past)
	require.NoError(t, err)
	for code, expires := range map[string]time.Time{"code-old": past, "code-new": future} {
		require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: code, TenantID: tn.id, ClientID: "shop", ExpiresAt: expires}))
	}
	flows := map[string]uuid.UUID{"old": uuid.New(), "new": uuid.New()}
	for name, expires := range map[string]time.Time{"old": past, "new": future} {
		require.NoError(t, s.SaveInteractionSession(ctx, model.InteractionSession{
			ID: flows[name], TenantID: tn.id, PartitionID: tn.partition, ClientID: "shop", RedirectURI: "https://cb", ExpiresAt: expires,
		}))
	}

	require.NoError(t, s.PruneExpiredTokens(ctx))

	count := func(query string) int {
		var n int
		require.NoError(t, s.pool.QueryRow(ctx, query).Scan(&n))
		return n
	}
	assert.Equal(t, 1, count(`SELECT count(*) FROM revoked_tokens`), "the revocation that is still in force stays")
	assert.Equal(t, 1, count(`SELECT count(*) FROM revoked_tokens WHERE token_id = 'new'`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM pushed_authorization_requests`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM pushed_authorization_requests WHERE request_uri = 'par-new'`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM dpop_proofs`), "a proof whose replay window closed is forgotten")
	assert.Equal(t, 1, count(`SELECT count(*) FROM dpop_proofs WHERE jti = 'jti-new'`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM auth_sessions`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM auth_sessions WHERE code = 'code-new'`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM interaction_sessions`))
	_, err = s.GetInteractionSession(ctx, tn.id, flows["new"])
	assert.NoError(t, err)
	_, err = s.GetInteractionSession(ctx, tn.id, flows["old"])
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound)
}

func TestIntegration_AnInteractionIsUsedOnceAndOnlyByItsTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.flow.example.com", false)
	b := seedTenant(t, s, "b.flow.example.com", false)
	flow := model.InteractionSession{
		ID: uuid.New(), TenantID: a.id, PartitionID: a.partition, ClientID: "shop", RedirectURI: "https://shop.example.com/cb",
		CodeChallenge: "challenge", ChallengeMethod: "S256", IDPHint: "corp", ExpiresAt: time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond),
		State: "state-1", Nonce: "nonce-1", ACRValues: "aal2",
	}
	require.NoError(t, s.SaveInteractionSession(ctx, flow))

	_, err := s.GetInteractionSession(ctx, b.id, flow.ID)
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound, "another tenant does not see the flow")
	_, err = s.GetAndConsumeInteractionSession(ctx, b.id, flow.ID)
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound, "and cannot spend it")

	read, err := s.GetInteractionSession(ctx, a.id, flow.ID)
	require.NoError(t, err)
	assert.Equal(t, "state-1", read.State)
	assert.Equal(t, "corp", read.IDPHint)
	assert.Equal(t, "aal2", read.ACRValues)

	consumed, err := s.GetAndConsumeInteractionSession(ctx, a.id, flow.ID)
	require.NoError(t, err, "reading does not spend the flow, and the attempts of another tenant did not either")
	assert.Equal(t, flow.CodeChallenge, consumed.CodeChallenge)
	assert.Equal(t, flow.ChallengeMethod, consumed.ChallengeMethod)
	assert.Equal(t, "nonce-1", consumed.Nonce)
	assert.Equal(t, "corp", consumed.IDPHint)
	assert.Equal(t, "aal2", consumed.ACRValues)
	assert.True(t, flow.ExpiresAt.Equal(consumed.ExpiresAt))

	_, err = s.GetAndConsumeInteractionSession(ctx, a.id, flow.ID)
	assert.ErrorIs(t, err, port.ErrInteractionSessionNotFound, "a flow is used once")
}

// A pushed request that names no scope is a valid one (the group's defaults apply when it is used), and the handler hands
// the storage a nil list for it. The column is NOT NULL, and a nil slice is sent as NULL, so the request used to fail with a
// 500 on Postgres while the memory adapter, which stores whatever it is given, accepted it.
func TestIntegration_APushedRequestThatNamesNoScopeIsStoredAndComesBackWithAnEmptyList(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "par.noscope.example.com", false)
	require.NoError(t, s.SavePAR(ctx, model.PushedAuthorizationRequest{
		RequestURI: "urn:noscope", TenantID: tn.id, ClientID: "shop", ExpiresAt: time.Now().Add(time.Minute),
	}))

	got, err := s.GetAndConsumePAR(ctx, tn.id, "urn:noscope")

	require.NoError(t, err)
	assert.Empty(t, got.Scopes)
}

// An authorization code that names no scope is stored too: the scopes of the group apply when it is exchanged. The column is
// NOT NULL like the one of the pushed request.
func TestIntegration_AnAuthorizationCodeThatNamesNoScopeIsStored(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "code.noscope.example.com", false)
	require.NoError(t, s.SaveAuthSession(ctx, model.AuthorizationCodeSession{
		Code: "code-1", TenantID: tn.id, ClientID: "shop", ExpiresAt: time.Now().Add(time.Minute),
	}))

	got, err := s.GetAndConsumeAuthSession(ctx, tn.id, "code-1")

	require.NoError(t, err)
	assert.Empty(t, got.Scopes)
}
