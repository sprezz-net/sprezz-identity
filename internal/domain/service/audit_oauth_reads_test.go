package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (w *refreshWorld) introspect(token string, authenticated bool) (*model.IntrospectionResponse, error) {
	return w.svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, IsClientAuthenticated: authenticated, TargetTokenString: token,
	})
}

func (w *refreshWorld) userInfoWith(header string) error {
	_, err := w.svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{
		TenantID: w.tenant.ID, AuthorizationHeader: header, HTTPMethod: "GET",
	})
	return err
}

// A resource server introspects on every request it gets. An event for each would be an access log, so the ones that are
// fine are not published, and that is the rule this test holds.
func TestAudit_AnIntrospectionThatIsAnsweredIsNotPublishedWhateverTheAnswer(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")
	require.NoError(t, w.revoke(refreshTestClient, tokens.AccessToken))
	sink.events = nil

	for _, token := range []string{tokens.AccessToken, "garbage", "a.b.c"} {
		got, err := w.introspect(token, true)
		require.NoError(t, err)
		assert.False(t, got.Active)
	}
	fresh := w.signIn("openid", "offline_access")
	sink.events = nil
	got, err := w.introspect(fresh.AccessToken, true)
	require.NoError(t, err)
	assert.True(t, got.Active)

	assert.Empty(t, sink.types(), "a token that is active, revoked, expired or foreign is a normal answer")
}

func TestAudit_AnIntrospectionWithoutAuthenticationIsRefusedAndPublished(t *testing.T) {
	w, sink := auditedRevocationWorld(t)

	_, err := w.introspect("whatever", false)

	require.ErrorIs(t, err, port.ErrInvalidClient)
	e := sink.only(t, model.IntrospectTokenFailedEvent)
	assert.Equal(t, reasonClientNotAuth, e.Reason)
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, w.tenant.ID, e.TenantID)
}

func TestAudit_AnIntrospectionWithoutATokenIsRefusedAndPublished(t *testing.T) {
	w, sink := auditedRevocationWorld(t)

	_, err := w.introspect("", true)

	require.ErrorIs(t, err, port.ErrInvalidRequest)
	assert.Equal(t, reasonMissingToken, sink.only(t, model.IntrospectTokenFailedEvent).Reason)
}

// Asking this tenant about a token of another is not an ordinary inactive token. The client is told active:false like for any
// other, so it learns nothing; the trail says what it was, without the token.
func TestAudit_AnIntrospectionOfATokenOfAnotherTenantIsPublishedAndAnsweredAsInactive(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")
	sink.events = nil

	got, err := w.svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
		TenantID: uuid.New(), ClientID: refreshTestClient, IsClientAuthenticated: true, TargetTokenString: tokens.AccessToken,
	})

	require.NoError(t, err)
	assert.False(t, got.Active, "the answer is the same as for any inactive token")
	e := sink.only(t, model.IntrospectTokenFailedEvent)
	assert.Equal(t, string(causeCrossTenant), e.Reason)
	for _, v := range append([]string{e.Reason, e.Actor.ID}, mapValues(e.Details)...) {
		assert.NotContains(t, v, tokens.AccessToken)
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestAudit_EveryRefusalOfUserInfoHasItsOwnCodeAndTheAnswerStaysTheSame(t *testing.T) {
	w, sink := auditedRevocationWorld(t)
	tokens := w.signIn("openid", "offline_access")
	require.NoError(t, w.revoke(refreshTestClient, tokens.AccessToken))
	sink.events = nil

	tests := []struct{ name, header, reason, cause string }{
		{"no credentials", "", userInfoNoCredentials, ""},
		{"a scheme that is not ours", "Basic abc", userInfoUnsupportedScheme, ""},
		{"an empty token", "Bearer ", userInfoNoCredentials, "empty_token"},
		{"a token that is garbage", "Bearer garbage", userInfoTokenInactive, string(causeInvalid)},
		{"a token that was revoked", "Bearer " + tokens.AccessToken, userInfoTokenInactive, string(causeRevoked)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink.events = nil

			err := w.userInfoWith(tt.header)

			require.ErrorIs(t, err, port.ErrInvalidGrant, "the handler maps it as before")
			e := sink.only(t, model.UserInfoRequestFailedEvent)
			assert.Equal(t, tt.reason, e.Reason)
			assert.Equal(t, tt.cause, e.Details["cause"])
			assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
			for _, v := range append([]string{e.Reason}, mapValues(e.Details)...) {
				assert.NotContains(t, v, tokens.AccessToken)
				assert.NotContains(t, v, "garbage")
			}
		})
	}
}
