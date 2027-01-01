package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// process runs the public endpoint of the service (sanitation, then the registration) as the handler does.
func (w *dcrWorld) process(payload model.DynamicRegistrationPayload) error {
	_, err := w.svc.ProcessDynamicRegistration(context.Background(), w.tenant.ID, payload)
	return err
}

func auditedDCR(t *testing.T, mode model.DCRMode) (*dcrWorld, *recordingEvent) {
	t.Helper()
	w := newDCRWorld(t, mode)
	sink := &recordingEvent{}
	w.svc.event = sink
	return w, sink
}

// Each way a registration can be refused is its own code in the trail, and it is the code of the sentinel, so that it cannot
// drift from the words of a message.
func TestAudit_EachRefusalOfARegistrationHasItsOwnCode(t *testing.T) {
	tests := []struct {
		name    string
		mode    model.DCRMode
		prepare func(w *dcrWorld, t *testing.T)
		payload model.DynamicRegistrationPayload
		code    error
	}{
		{"a tenant that offers none", model.DCRModeOff, nil, model.DynamicRegistrationPayload{ApplicationName: "x"}, port.ErrDCRDisabled},
		{"a statement that is not sent", model.DCRModeSoftwareStatement, nil, model.DynamicRegistrationPayload{ApplicationName: "x"}, port.ErrDCRStatementRequired},
		{"a name that is not sent", model.DCRModePublic, nil, model.DynamicRegistrationPayload{}, port.ErrDCRClientNameRequired},
		{"a name that is too long", model.DCRModePublic, nil, model.DynamicRegistrationPayload{ApplicationName: string(make([]byte, 200))}, port.ErrDCRPayloadInvalid},
		{"a name with markup", model.DCRModePublic, nil, model.DynamicRegistrationPayload{ApplicationName: "<script>"}, port.ErrDCRPayloadInvalid},
		{"a scope with illegal characters", model.DCRModePublic, nil, model.DynamicRegistrationPayload{ApplicationName: "x", AllowedScopes: "a;b"}, port.ErrDCRPayloadInvalid},
		{"an anchor that is not set", model.DCRModePublic, func(w *dcrWorld, t *testing.T) {
			w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = "" })
		}, model.DynamicRegistrationPayload{ApplicationName: "x"}, port.ErrDCRAnchorNotConfigured},
		{"an anchor that names nothing", model.DCRModePublic, func(w *dcrWorld, t *testing.T) {
			w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = "no-such-profile;web-group" })
		}, model.DynamicRegistrationPayload{ApplicationName: "x"}, port.ErrDCRTargetUnknown},
		{"an anchor that is malformed", model.DCRModePublic, func(w *dcrWorld, t *testing.T) {
			w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = "malformed" })
		}, model.DynamicRegistrationPayload{ApplicationName: "x"}, port.ErrDCRTargetUnknown},
		{"a public client on a confidential profile", model.DCRModePublic, func(w *dcrWorld, t *testing.T) {
			w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = dcrConfidentialAnchor })
		}, model.DynamicRegistrationPayload{ApplicationName: "x", TokenEndpointAuthMethod: model.AuthMethodNone}, port.ErrDCRPublicOnConfidential},
		{"a redirect that is not in the group", model.DCRModePublic, nil, model.DynamicRegistrationPayload{ApplicationName: "x", RedirectURIs: []string{"https://evil.example.net/cb"}}, port.ErrDCRRedirectNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, sink := auditedDCR(t, tt.mode)
			if tt.prepare != nil {
				tt.prepare(w, t)
			}

			err := w.process(tt.payload)

			require.ErrorIs(t, err, port.ErrInvalidRequest, "the error of the answer is as before")
			require.ErrorIs(t, err, tt.code)
			e := sink.only(t, model.DynamicClientRegistrationFailedEvent)
			assert.Equal(t, tt.code.Error(), e.Reason)
			assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
			assert.Equal(t, model.AuditActorAnonymous, e.Actor.Kind)
			assert.Equal(t, w.tenant.ID, e.TenantID)
			assert.Equal(t, string(tt.mode), e.Details["dcr_mode"])
			assert.Empty(t, sink.ofTypeIn(model.DynamicClientRegisteredEvent))
		})
	}
}

// The name of the client is chosen by whoever asks. The event is for finding out what happened, and does not need it.
func TestAudit_ARefusedRegistrationHoldsNothingThatTheRequestSaid(t *testing.T) {
	w, sink := auditedDCR(t, model.DCRModePublic)

	err := w.process(model.DynamicRegistrationPayload{
		ApplicationName: "Totally Legit Client", RedirectURIs: []string{"https://evil.example.net/cb?code=SECRET"},
		SoftwareStatement: "eyJhbGciOiJub25lIn0.eyJ4IjoxfQ.sig",
	})

	require.Error(t, err)
	e := sink.only(t, model.DynamicClientRegistrationFailedEvent)
	for _, v := range append([]string{e.Reason, e.ClientID, e.Actor.ID}, mapValues(e.Details)...) {
		assert.NotContains(t, v, "Totally Legit Client")
		assert.NotContains(t, v, "evil.example.net")
		assert.NotContains(t, v, "SECRET")
		assert.NotContains(t, v, "eyJ")
	}
}

// A failure of the storage is not a refusal of the request, and is not published as one.
func TestAudit_AFailureOfTheStorageIsNotARefusedRegistration(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}

	svc.auditRegistrationRefused(context.Background(), [16]byte{1}, assert.AnError)
	svc.auditRegistrationRefused(context.Background(), [16]byte{1}, nil)

	assert.Empty(t, sink.types())
	assert.Empty(t, registrationRefusalReason(assert.AnError))
}

func TestAudit_ARefusedRegistrationIsNoisyAndASuccessIsStandard(t *testing.T) {
	assert.Equal(t, model.AuditRetentionNoisy, model.DynamicClientRegistrationFailedEvent.RetentionClass())
	assert.Equal(t, model.AuditRetentionStandard, model.DynamicClientRegisteredEvent.RetentionClass())
}
