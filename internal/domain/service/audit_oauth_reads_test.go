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
		TenantID: w.tenant.ID, ClientID: refreshTestClient, IsClientAuthenticated: authenticated, ClientAuthMethod: string(model.AuthMethodClientSecretBasic), TargetTokenString: token,
	})
}

func (w *refreshWorld) userInfoWith(header string) error {
	_, err := w.svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{
		TenantID: w.tenant.ID, AuthorizationHeader: header, HTTPMethod: "GET",
	})
	return err
}

// A resource server introspects on every request it gets, so an answered call is not an event of the trail: it is said to the
// counter of the audit adapter, as a hand-off event that no sink stores, and the counter publishes a minute of them as one
// rollup per client. The refusals are the events of the trail. This is what the domain says for each kind of answer.
func TestAudit_AnAnsweredIntrospectionIsHandedOffWithItsAnswerAndNothingElse(t *testing.T) {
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

	called := sink.only(t, model.IntrospectTokenCalledEvent)
	assert.Equal(t, "active", called.Details["answer"])
	assert.Equal(t, refreshTestClient, called.ClientID)
	assert.Equal(t, w.tenant.ID, called.TenantID)
	assert.Empty(t, sink.ofTypeIn(model.IntrospectTokenFailedEvent), "an inactive token is a normal answer, and not a refusal")
	assert.Empty(t, called.Target.ID, "the subject of the token is not handed over")
	for _, v := range mapValues(called.Details) {
		assert.NotContains(t, v, fresh.AccessToken)
	}
}

func TestAudit_AnInactiveAnswerIsHandedOffAsInactive(t *testing.T) {
	w, sink := auditedRevocationWorld(t)

	got, err := w.introspect("garbage", true)

	require.NoError(t, err)
	assert.False(t, got.Active)
	assert.Equal(t, "inactive", sink.only(t, model.IntrospectTokenCalledEvent).Details["answer"])
}

// A call that was refused is the event of the refusal, and is not counted as an answered call too.
func TestAudit_ARefusedIntrospectionIsNotAlsoHandedOffAsAnAnsweredOne(t *testing.T) {
	w, sink := auditedRevocationWorld(t)

	_, _ = w.introspect("whatever", false)
	_, _ = w.introspect("", true)

	assert.Empty(t, sink.ofTypeIn(model.IntrospectTokenCalledEvent))
	assert.Len(t, sink.ofTypeIn(model.IntrospectTokenFailedEvent), 2)
}

// The same for userinfo: one hand-off for an answered request, with the client of the token and nothing of the user.
func TestAudit_AnAnsweredUserInfoRequestIsHandedOffWithTheClientOnly(t *testing.T) {
	w, tokens := userInfoWorld(t, nil)
	sink := &recordingEvent{}
	w.svc.event = sink

	_, err := w.svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{
		TenantID: w.tenant.ID, AuthorizationHeader: "Bearer " + tokens.AccessToken, HTTPMethod: "GET",
	})

	require.NoError(t, err)
	called := sink.only(t, model.UserInfoRequestCalledEvent)
	assert.Equal(t, refreshTestClient, called.ClientID)
	assert.Equal(t, w.tenant.ID, called.TenantID)
	assert.Empty(t, called.Target.ID)
	assert.Empty(t, called.Details)
}

// A refused userinfo request is the event of the refusal only.
func TestAudit_ARefusedUserInfoRequestIsNotAlsoHandedOff(t *testing.T) {
	w, sink := auditedRevocationWorld(t)

	_ = w.userInfoWith("Bearer garbage")

	assert.Empty(t, sink.ofTypeIn(model.UserInfoRequestCalledEvent))
	assert.Len(t, sink.ofTypeIn(model.UserInfoRequestFailedEvent), 1)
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
		TenantID: uuid.New(), ClientID: refreshTestClient, IsClientAuthenticated: true, ClientAuthMethod: string(model.AuthMethodClientSecretBasic), TargetTokenString: tokens.AccessToken,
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
