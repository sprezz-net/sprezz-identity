package service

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

func TestRevoke_ARefreshTokenOfAnotherClientIsRefusedAndStaysValid(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")

	err := w.revoke("another-client", tokens.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidClient)
	_, err = w.refresh(tokens.RefreshToken)
	assert.NoError(t, err, "the owner can still use it: nobody else could end it")
	e := sink.only(t, model.RevokeTokenFailedEvent)
	assert.Equal(t, revokeAnotherClient, e.Reason)
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.Equal(t, model.AuditSeverityWarning, e.Severity, "ending the tokens of somebody else is not a client mistake")
}

func TestRevoke_ARefreshTokenOfAnotherTenantIsRefused(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")

	err := w.svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
		TenantID: uuid.New(), ClientID: refreshTestClient, IsClientAuthenticated: true, TokenString: tokens.RefreshToken,
	})

	require.ErrorIs(t, err, port.ErrInvalidClient)
	assert.Equal(t, revokeAnotherTenant, sink.only(t, model.RevokeTokenFailedEvent).Reason)
	_, err = w.refresh(tokens.RefreshToken)
	assert.NoError(t, err)
}

func TestRevoke_AnAccessTokenOfAnotherClientIsRefused(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")

	err := w.revoke("another-client", tokens.AccessToken)

	require.ErrorIs(t, err, port.ErrInvalidClient)
	assert.Equal(t, revokeAnotherClient, sink.only(t, model.RevokeTokenFailedEvent).Reason)
	assert.True(t, w.active(tokens.AccessToken))
}

// The second bug this fixes: the ownership check used to read the client from a token nobody had verified, so a token made up
// with the right client and somebody else's jti passed it, and the jti of the victim went on the blacklist.
func TestRevoke_AForgedTokenCannotBlacklistTheTokenOfSomebodyElse(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	victim := w.signIn("openid", "offline_access")
	forged := forgedJWT(t, map[string]any{"jti": jtiOf(t, victim.AccessToken), "client_id": refreshTestClient, "tid": w.tenant.ID.String()})

	err := w.revoke(refreshTestClient, forged)

	require.NoError(t, err, "RFC 7009: a token that is not valid is a success, and it says nothing more")
	assert.True(t, w.active(victim.AccessToken), "the token of the victim was not revoked")
	assert.Equal(t, revokeNotKnown, sink.only(t, model.RevokeTokenFailedEvent).Reason)
	assert.Empty(t, sink.ofTypeIn(model.RevokeTokenEvent))
}

func TestRevoke_ATokenThatIsNotKnownIsASuccessThatSaysNothing(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := []string{"no-such-refresh-token", "garbage", "a.b.c", "eyJhbGciOiJub25lIn0.eyJqdGkiOiJ4In0."}

	for _, token := range tokens {
		assert.NoError(t, w.revoke(refreshTestClient, token), token)
	}

	failed := sink.ofTypeIn(model.RevokeTokenFailedEvent)
	require.Len(t, failed, len(tokens))
	for _, e := range failed {
		assert.Equal(t, revokeNotKnown, e.Reason)
		assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
		assert.Equal(t, model.AuditSeverityInfo, e.Severity, "a client that revokes what is gone already is not an incident")
		for _, token := range tokens {
			assert.NotContains(t, e.Reason+e.Details["jti"]+e.Details["token_family"], token)
		}
	}
}

// A fault of the server is not an outcome of the request: the client is told, and nothing is published as if it were one.
func TestRevoke_AFailureToWriteTheBlacklistIsAnErrorAndNotAnEvent(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")
	w.svc.storage = failingBlacklist{Storage: w.storage}

	err := w.revoke(refreshTestClient, tokens.AccessToken)

	require.Error(t, err)
	assert.Empty(t, sink.ofTypeIn(model.RevokeTokenEvent), "nothing was revoked")
	assert.Empty(t, sink.ofTypeIn(model.RevokeTokenFailedEvent), "and it was not a refusal")
}

type failingBlacklist struct{ port.Storage }

func (failingBlacklist) RevokeToken(context.Context, string, time.Time) error { return assert.AnError }
