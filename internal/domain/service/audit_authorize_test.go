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

func auditedAuthorizeWorld(t *testing.T) (*refreshWorld, *recordingEvent) {
	t.Helper()
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	return w, sink
}

// What the event says of a code is who asked, for whom, and what it may be traded for. The code is the credential.
func TestAudit_ACodeThatWasIssuedIsPublishedWithoutTheCode(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)
	w.pkceProfile(t, true, true)

	result, err := w.authorize(pkceChallenge, "S256")

	require.NoError(t, err)
	e := sink.only(t, model.RequestAuthorizationCodeEvent)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, w.userID.String(), e.Target.ID)
	assert.Equal(t, "openid", e.Details["scopes"])
	assert.Equal(t, "true", e.Details["pkce"])
	assert.Equal(t, "https://app.example.com/cb", e.Details["redirect_uri"])
	assert.NotEmpty(t, e.Details["session_id"])
	assert.Equal(t, w.tenant.ID, e.TenantID)
	code := w.issuedCode(t, result.RedirectURL).Code
	for k, v := range e.Details {
		assert.NotContains(t, v, code, "the code is not recorded: %s", k)
		assert.NotContains(t, v, "state-0123456789-abcdef", "nor the state: %s", k)
	}
	assert.NotContains(t, e.Reason, code)
}

func TestAudit_ACodeWithoutPKCESaysSo(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)
	w.pkceProfile(t, false, false)

	_, err := w.authorize("", "")

	require.NoError(t, err)
	assert.Equal(t, "false", sink.only(t, model.RequestAuthorizationCodeEvent).Details["pkce"])
}

// A client that is not known is not an identity, but the name that was tried is what an investigator looks for.
func TestAudit_ARequestFromAnUnknownClientIsDenied(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)

	_, err := w.svc.ProcessAuthorizeRequest(context.Background(), port.AuthorizeRequestCommand{
		TenantID: w.tenant.ID, ClientID: "nobody", RedirectURI: "https://app.example.com/cb", State: "state-0123456789-abcdef",
	})

	require.ErrorIs(t, err, port.ErrInvalidClient)
	e := sink.only(t, model.AuthorizationDeniedEvent)
	assert.Equal(t, "nobody", e.ClientID)
	assert.Equal(t, "invalid_client", e.Reason)
	assert.Equal(t, deniedKindAuthorize, e.Details["kind"])
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.Empty(t, sink.ofTypeIn(model.RequestAuthorizationCodeEvent))
}

func TestAudit_ARequestForAClientThatIsSwitchedOffHasItsOwnReason(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)
	off := *w.app
	off.IsEnabled = false
	require.NoError(t, w.storage.UpdateApplication(context.Background(), w.tenant.ID, refreshTestClient, off), "the store keeps copies: it has to be told")

	_, err := w.authorize("", "")

	require.ErrorIs(t, err, port.ErrInvalidClient)
	assert.Equal(t, "client_disabled", sink.only(t, model.AuthorizationDeniedEvent).Reason)
}

func TestAudit_AReplayedRequestURIIsDeniedAsSuch(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)

	_, err := w.svc.ProcessAuthorizeRequest(context.Background(), port.AuthorizeRequestCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RequestURI: model.URIPrefixPAR + uuid.NewString(),
	})

	require.ErrorIs(t, err, port.ErrInvalidRequest)
	e := sink.only(t, model.AuthorizationDeniedEvent)
	assert.Equal(t, "request_uri_invalid", e.Reason)
	for _, v := range e.Details {
		assert.NotContains(t, v, model.URIPrefixPAR, "the handle is a credential, even a wrong one")
	}
}

// The refusals that have an event of their own are not published a second time as a denial.
func TestAudit_ARefusalThatHasItsOwnEventIsNotAlsoADenial(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)
	w.pkceProfile(t, true, true)
	_, err := w.authorize("", "")
	require.ErrorIs(t, err, port.ErrPKCEChallengeRequired, "PKCE is required")
	_, err = w.svc.ProcessAuthorizeRequest(context.Background(), port.AuthorizeRequestCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RedirectURI: "https://evil.example.net/cb", State: "state-0123456789-abcdef",
		CodeChallenge: pkceChallenge, ChallengeMethod: "S256",
	})
	require.ErrorIs(t, err, ErrClientRedirectNotAllowed, "a redirect nobody registered, with a challenge that is fine")

	assert.ElementsMatch(t, []model.AuditEventType{model.PKCEValidationFailedEvent, model.RedirectURIRejectedEvent}, sink.types())
}

func TestAudit_APushedRequestIsPublishedWithoutTheHandleItReturns(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)
	w.pkceProfile(t, false, false)

	pushed, err := w.push(pkceChallenge, "S256")

	require.NoError(t, err)
	e := sink.only(t, model.PushedAuthorizationRequestEvent)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, "true", e.Details["pkce"])
	for k, v := range e.Details {
		assert.NotContains(t, v, pushed.RequestURI, "the request_uri is a one-time handle: %s", k)
	}
}

func TestAudit_APushedRequestThatDoesNotAuthenticateIsDeniedWithItsKind(t *testing.T) {
	w, sink := auditedAuthorizeWorld(t)

	_, err := w.svc.ProcessPushedAuthorization(context.Background(), port.PushedAuthCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, IsClientAuthenticated: false,
	})

	require.ErrorIs(t, err, port.ErrInvalidClient)
	e := sink.only(t, model.AuthorizationDeniedEvent)
	assert.Equal(t, deniedKindPAR, e.Details["kind"])
	assert.Equal(t, "client_not_authenticated", e.Reason)
	assert.Empty(t, sink.ofTypeIn(model.PushedAuthorizationRequestEvent))
}

// A failure of the server is not an attack, and must not look like one.
func TestAudit_ServerFailuresAreNotDenials(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditAuthorizationDenied(context.Background(), uuid.New(), "c", deniedKindAuthorize, assert.AnError)
	svc.auditAuthorizationDenied(context.Background(), uuid.New(), "c", deniedKindAuthorize, nil)

	assert.Empty(t, sink.types())
}
