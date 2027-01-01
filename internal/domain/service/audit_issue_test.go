package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditedIssueWorld(t *testing.T) (*refreshWorld, *recordingEvent) {
	t.Helper()
	w := newRefreshWorld(t)
	w.allowSessionRevocation(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	return w, sink
}

// One event for every issuance, whatever the grant, so that "every token ever issued" is one query.
func TestAudit_TheCodeGrantPublishesOneIssueTokenEventWithoutTheTokens(t *testing.T) {
	w, sink := auditedIssueWorld(t)

	tokens := w.signIn("openid", "offline_access")

	e := sink.only(t, model.IssueTokenEvent)
	assert.Equal(t, "authorization_code", e.Details["grant_type"])
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, model.AuditActorClient, e.Actor.Kind)
	assert.Equal(t, w.userID.String(), e.Target.ID, "the user the tokens are for")
	assert.Equal(t, "openid offline_access", e.Details["scopes"])
	assert.Equal(t, "true", e.Details["refresh"])
	assert.Equal(t, "true", e.Details["id_token"])
	assert.Equal(t, "false", e.Details["dpop_bound"])
	assert.NotEmpty(t, e.Details["jti"], "a token is traced by its jti")
	assert.NotEmpty(t, e.Details["token_family"])
	assert.Equal(t, w.tenant.ID, e.TenantID)
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	for k, v := range e.Details {
		for _, secret := range []string{tokens.AccessToken, tokens.IDToken, tokens.RefreshToken} {
			assert.NotContains(t, v, secret, "no token is in the event: %s", k)
		}
	}
	assert.NotContains(t, e.Reason, tokens.RefreshToken)
}

func TestAudit_ARefreshIsTheSameEventWithItsGrantAndTheFamilyItContinues(t *testing.T) {
	w, sink := auditedIssueWorld(t)
	first := w.signIn("openid", "offline_access")

	_, err := w.refresh(first.RefreshToken)

	require.NoError(t, err)
	issued := sink.ofTypeIn(model.IssueTokenEvent)
	require.Len(t, issued, 2)
	assert.Equal(t, "authorization_code", issued[0].Details["grant_type"])
	assert.Equal(t, "refresh_token", issued[1].Details["grant_type"])
	assert.Equal(t, issued[0].Details["token_family"], issued[1].Details["token_family"], "the rotation is the same lineage")
	assert.NotEqual(t, issued[0].Details["jti"], issued[1].Details["jti"], "and each access token has its own jti")
}

func TestAudit_ATokenBoundToAKeyIsSaidToBe(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditTokensIssued(context.Background(), nil, issuedTokens{grant: model.GrantTypeAuthorizationCode, clientID: "c", subject: "u", bound: true})

	assert.Equal(t, "true", sink.only(t, model.IssueTokenEvent).Details["dpop_bound"])
}

// A machine token is for the client itself, so there is nobody to name as its target.
func TestAudit_AMachineTokenHasNoTargetAndNoSession(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditTokensIssued(context.Background(), nil, issuedTokens{grant: model.GrantTypeClientCredentials, clientID: "svc", subject: "svc", machine: true, scopes: []string{"api.read"}})

	e := sink.only(t, model.IssueTokenEvent)
	assert.Equal(t, "client_credentials", e.Details["grant_type"])
	assert.Empty(t, e.Target.ID)
	assert.NotContains(t, e.Details, "session_id")
	assert.Equal(t, "false", e.Details["refresh"])
}

func TestAudit_TheExchangeSaysWhatWasExchangedButNotTheToken(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditTokensIssued(context.Background(), nil, issuedTokens{
		grant: model.GrantTypeTokenExchange, clientID: "c", subject: "u",
		extra: map[string]string{"subject_token_type": "id_token", "external_issuer": "https://login.example.net"},
	})

	e := sink.only(t, model.IssueTokenEvent)
	assert.Equal(t, "https://login.example.net", e.Details["external_issuer"])
	assert.Equal(t, "id_token", e.Details["subject_token_type"])
}

func TestAudit_ATokenRequestRefusedForItsClientIsAFailedIssuanceWithTheGrantAndACode(t *testing.T) {
	w, sink := auditedIssueWorld(t)
	first := w.signIn("openid", "offline_access")
	sink.events = nil

	_, err := w.svc.RotateRefreshToken(context.Background(), port.RotateRefreshTokenCommand{
		TenantID: w.tenant.ID, ClientID: "another-client", RefreshToken: first.RefreshToken,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})

	require.ErrorIs(t, err, port.ErrInvalidGrant, "the client is refused as before")
	e := sink.only(t, model.IssueTokenFailedEvent)
	assert.Equal(t, "refresh_token", e.Details["grant_type"])
	assert.Equal(t, "invalid_grant", e.Reason)
	assert.Equal(t, "another-client", e.ClientID)
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.NotContains(t, e.Details, "jti", "nothing was issued")
	assert.NotContains(t, e.Reason, first.RefreshToken)
}

// A code that is wrong is the most common refusal there is, and is the one an attacker repeats.
func TestAudit_AnUnknownCodeIsAFailedIssuance(t *testing.T) {
	w, sink := auditedIssueWorld(t)

	_, err := w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: "a-code-nobody-issued",
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	e := sink.only(t, model.IssueTokenFailedEvent)
	assert.Equal(t, "authorization_code", e.Details["grant_type"])
	for _, v := range e.Details {
		assert.NotContains(t, v, "a-code-nobody-issued", "the code the client presented is a credential, even a wrong one")
	}
	assert.NotContains(t, e.Reason, "a-code-nobody-issued")
	assert.Empty(t, sink.ofTypeIn(model.IssueTokenEvent))
}
