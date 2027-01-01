package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (w *refreshWorld) revoke(client, token string) error {
	return w.svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
		TenantID: w.tenant.ID, ClientID: client, IsClientAuthenticated: true, TokenString: token,
	})
}

func auditedRevocationWorld(t *testing.T) (*refreshWorld, *recordingEvent) {
	t.Helper()
	w := newRefreshWorld(t)
	w.allowSessionRevocation(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	return w, sink
}

func (w *refreshWorld) active(token string) bool {
	w.t.Helper()
	got, err := w.svc.IntrospectToken(context.Background(), w.tenant.ID, refreshTestClient, token)
	require.NoError(w.t, err)
	return got.Active
}

// jtiOf reads the jti of a token that the test itself made.
func jtiOf(t *testing.T, token string) string {
	t.Helper()
	return claimsOf(t, token)["jti"].(string)
}

// forgedJWT is a token that this server did not sign: what an attacker would make to name somebody else's jti.
func forgedJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims(claims))
	token.Header["kid"] = "not-a-key-of-this-server"
	signed, err := token.SignedString([]byte("an-attacker-key-an-attacker-key-32"))
	require.NoError(t, err)
	return signed
}

// Revoking an access token puts its jti on the blacklist, which is what introspection and the userinfo endpoint consult.
func TestRevoke_AnAccessTokenOfTheClientIsBlacklistedAndNoLongerActive(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")
	require.True(t, w.active(tokens.AccessToken))

	require.NoError(t, w.revoke(refreshTestClient, tokens.AccessToken))

	assert.False(t, w.active(tokens.AccessToken))
	e := sink.only(t, model.RevokeTokenEvent)
	assert.Equal(t, revokedAccessToken, e.Details["token_type"])
	assert.Equal(t, jtiOf(t, tokens.AccessToken), e.Details["jti"], "a token is named by its jti, never by itself")
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, refreshTestClient, e.ClientID)
	for k, v := range e.Details {
		assert.NotContains(t, v, tokens.AccessToken, k)
	}
}

// The bug this fixes: a refresh token is an opaque value, not a JWT, so the revocation used to read nothing from it and
// answer success without revoking anything.
func TestRevoke_ARefreshTokenIsRevokedAndCannotBeUsedAgain(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")

	require.NoError(t, w.revoke(refreshTestClient, tokens.RefreshToken))

	_, err := w.refresh(tokens.RefreshToken)
	assert.ErrorIs(t, err, port.ErrInvalidGrant, "the token that was revoked is gone")
	e := sink.only(t, model.RevokeTokenEvent)
	assert.Equal(t, revokedRefreshFamily, e.Details["token_type"])
	assert.NotEmpty(t, e.Details["token_family"])
	for k, v := range e.Details {
		assert.NotContains(t, v, tokens.RefreshToken, k)
	}
}

// A refresh token stands for a grant, so revoking it takes the whole lineage: the child that a rotation made as well.
func TestRevoke_RevokingARefreshTokenTakesItsWholeFamily(t *testing.T) {
	w, _ := auditedRevocationWorld(t)
	first := w.signIn("openid", "offline_access")
	child, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)

	require.NoError(t, w.revoke(refreshTestClient, child.RefreshToken))

	_, err = w.refresh(child.RefreshToken)
	assert.ErrorIs(t, err, port.ErrInvalidGrant)
}

func TestRevoke_RevokingTwiceIsASuccessAndTheSecondSaysSo(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")

	require.NoError(t, w.revoke(refreshTestClient, tokens.AccessToken))
	require.NoError(t, w.revoke(refreshTestClient, tokens.AccessToken))

	assert.Len(t, sink.ofTypeIn(model.RevokeTokenEvent), 1)
	assert.Equal(t, revokeAlreadyDone, sink.only(t, model.RevokeTokenFailedEvent).Reason)
}
