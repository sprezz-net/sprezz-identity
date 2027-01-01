package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (w *refreshWorld) authorizeTo(redirect string) error {
	_, err := w.svc.ProcessAuthorizeRequest(context.Background(), port.AuthorizeRequestCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RedirectURI: redirect,
		State: "state-0123456789-abcdef", Scopes: []string{"openid"},
		ActiveSession: &model.SSOSession{ID: w.tenant.ID, TenantID: w.tenant.ID, PartitionID: w.partition.ID, State: model.SSOSessionActive, UserProfileID: w.userID},
	})
	return err
}

func TestAudit_ARedirectNobodyRegisteredIsPublishedWithTheClientAndTheReason(t *testing.T) {
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink

	err := w.authorizeTo("https://evil.example.net/steal")

	require.ErrorIs(t, err, port.ErrInvalidRequest)
	e := sink.only(t, model.RedirectURIRejectedEvent)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, model.AuditActorClient, e.Actor.Kind)
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.Equal(t, model.AuditSeverityWarning, e.Severity)
	assert.Equal(t, "not_registered_for_client", e.Reason)
	assert.Equal(t, redirectKindAuthorize, e.Details["kind"])
	assert.Equal(t, "https://evil.example.net/steal", e.Details["redirect_uri"])
	assert.Equal(t, w.tenant.ID, e.TenantID)
	assert.Equal(t, w.tenant.Domain, e.TenantDomain)
}

// A redirect URI is what the client sent, and it may carry a code or a state in its query. The event says where the code
// was to go, never what came with it.
func TestAudit_TheQueryAndFragmentOfARefusedRedirectAreNotInTheEvent(t *testing.T) {
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink

	_ = w.authorizeTo("https://evil.example.net/cb?code=SECRETCODE&state=SECRETSTATE#access_token=SECRETTOKEN")

	e := sink.only(t, model.RedirectURIRejectedEvent)
	for _, v := range e.Sanitized().Details {
		for _, secret := range []string{"SECRETCODE", "SECRETSTATE", "SECRETTOKEN", "code=", "#"} {
			assert.NotContains(t, v, secret)
		}
	}
	assert.Equal(t, "https://evil.example.net/cb", e.Details["redirect_uri"])
}

func TestAudit_EachKindOfRedirectRefusalHasItsOwnReasonCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code string
	}{
		{"malformed", ErrInvalidRedirectURI, "malformed"},
		{"not in the group", ErrClientRedirectNotAllowed, "not_registered_for_client"},
		{"not in the tenant", ErrRedirectNotAllowed, "not_allowed_for_tenant"},
		{"not a post-logout uri of the group", ErrPostLogoutRedirectNotAllowed, "post_logout_not_registered"},
		{"wrapped", wrapped(ErrClientRedirectNotAllowed), "not_registered_for_client"},
		{"a failure that is not a refusal", assert.AnError, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.code, redirectRefusalReason(tt.err))
		})
	}
}

func wrapped(err error) error { return &wrapper{err} }

type wrapper struct{ error }

func (w *wrapper) Unwrap() error { return w.error }

func TestAudit_AServerFailureIsNotPublishedAsARefusedRedirect(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditRedirectRefused(context.Background(), nil, "c", redirectKindAuthorize, "https://x.example.com/cb", assert.AnError)
	svc.auditRedirectRefused(context.Background(), nil, "c", redirectKindAuthorize, "https://x.example.com/cb", nil)

	assert.Empty(t, sink.types())
}

func TestAudit_ARegisteredRedirectPublishesNothing(t *testing.T) {
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink

	require.NoError(t, w.authorizeTo("https://app.example.com/cb"))

	assert.Equal(t, []model.AuditEventType{model.RequestAuthorizationCodeEvent}, sink.types(), "the side of the false positive: a registered redirect is a code that was issued, and no refusal")
}

func TestAudit_ARefusedRedirectWithoutAClientIsAnonymous(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditRedirectRefused(context.Background(), nil, "", redirectKindPostLogout, "https://x.example.com/bye", ErrPostLogoutRedirectNotAllowed)

	e := sink.only(t, model.RedirectURIRejectedEvent)
	assert.Equal(t, model.AuditActorAnonymous, e.Actor.Kind)
	assert.Empty(t, e.ClientID)
	assert.Equal(t, redirectKindPostLogout, e.Details["kind"])
	assert.Equal(t, "post_logout_not_registered", e.Reason)
}

func TestAudit_APostLogoutRedirectOfAnotherClientIsPublishedAsTheSameEventWithItsKind(t *testing.T) {
	f := newPartnerFixture(t)
	sink := &recordingEvent{}
	f.svc.event = sink

	f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: partnerURI + "?x=SECRET"})

	e := sink.only(t, model.RedirectURIRejectedEvent)
	assert.Equal(t, redirectKindPostLogout, e.Details["kind"])
	assert.Equal(t, "post_logout_not_registered", e.Reason)
	assert.Equal(t, "shop", e.ClientID, "the client of the verified hint")
	assert.Equal(t, partnerURI, e.Details["redirect_uri"])
}

func TestAudit_AnAcceptedPostLogoutRedirectIsNotARejectedRedirect(t *testing.T) {
	f := newPartnerFixture(t)
	sink := &recordingEvent{}
	f.svc.event = sink

	f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Empty(t, sink.ofTypeIn(model.RedirectURIRejectedEvent))
	assert.Equal(t, []model.AuditEventType{model.SignOffEvent}, sink.types(), "the sign-off itself is published")
}
