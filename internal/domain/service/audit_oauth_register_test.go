package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user that is gone is refused with the client and the user named, so an investigator can see whose token it was.
func TestAudit_UserInfoForAUserWhoIsGoneIsRefusedWithTheClientAndTheUser(t *testing.T) {
	w, tokens := userInfoWorld(t, nil)
	sink := &recordingEvent{}
	w.svc.event = sink
	require.NoError(t, w.storage.DeleteUserProfile(context.Background(), w.tenant.ID, w.partition.ID, w.userID))

	err := w.userInfoWith("Bearer " + tokens.AccessToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	e := sink.only(t, model.UserInfoRequestFailedEvent)
	assert.Equal(t, userInfoUserNotFound, e.Reason)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, w.userID.String(), e.Target.ID)
	assert.NotContains(t, e.Details, "cause")
}

// A proof that is refused has its own event, and the request must not be published as a second one.
func TestAudit_UserInfoRefusedForItsProofIsADPoPEventAndNotAlsoAUserInfoFailure(t *testing.T) {
	w, tokens := userInfoWorld(t, nil)
	sink := &recordingEvent{}
	w.svc.event = sink

	err := w.userInfoWith("DPoP " + tokens.AccessToken) // the token is not bound to a key, so the DPoP scheme is refused

	require.ErrorIs(t, err, port.ErrInvalidDPoPProof)
	assert.Equal(t, []model.AuditEventType{model.DPoPProofRejectedEvent}, sink.types())
}

// An answered userinfo request is a read like any other, and is not an event of the trail: the only thing published is the
// hand-off that the counter of the audit adapter turns into a rollup.
func TestAudit_UserInfoThatIsAnsweredIsOnlyHandedOffToTheCounter(t *testing.T) {
	w, tokens := userInfoWorld(t, nil)
	sink := &recordingEvent{}
	w.svc.event = sink

	claims, err := w.svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{
		TenantID: w.tenant.ID, AuthorizationHeader: "Bearer " + tokens.AccessToken, HTTPMethod: "GET",
	})

	require.NoError(t, err)
	assert.Equal(t, w.userID.String(), claims.Subject)
	assert.Equal(t, []model.AuditEventType{model.UserInfoRequestCalledEvent}, sink.types())
	assert.True(t, model.UserInfoRequestCalledEvent.HandOff(), "and no sink stores it")
}

func TestAudit_ARegisteredClientIsPublishedWithWhatItIsAndNeverItsSecret(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)
	w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = dcrConfidentialAnchor })
	sink := &recordingEvent{}
	w.svc.event = sink

	app, secret, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "Billing", RedirectURIs: []string{"https://app.example.com/cb"}})

	require.NoError(t, err)
	require.NotEmpty(t, secret)
	e := sink.only(t, model.DynamicClientRegisteredEvent)
	assert.Equal(t, app.ClientID, e.ClientID)
	assert.Equal(t, app.ClientID, e.Target.ID)
	assert.Equal(t, "client", e.Target.Kind)
	assert.Equal(t, "Billing", e.Details["client_name"])
	assert.Equal(t, "confidential-profile", e.Details["profile"])
	assert.Equal(t, "web-group", e.Details["group"])
	assert.Equal(t, string(model.DCRModePublic), e.Details["dcr_mode"])
	assert.Equal(t, "true", e.Details["confidential"])
	assert.Equal(t, "1", e.Details["redirect_uris"])
	assert.Equal(t, w.tenant.ID, e.TenantID)
	assert.Equal(t, model.AuditRetentionStandard, e.Type.RetentionClass(), "a client that now exists is kept")
	stored := e.Sanitized()
	for k, v := range stored.Details {
		assert.NotContains(t, v, secret, "the secret is shown once, to the client: %s", k)
		assert.NotContains(t, v, *app.ClientSecretHash, "and its hash is not for the trail either: %s", k)
	}
}

func TestAudit_ARegistrationThatWasRefusedIsNotPublishedAsARegisteredClient(t *testing.T) {
	w := newDCRWorld(t, model.DCRModeOff)
	sink := &recordingEvent{}
	w.svc.event = sink

	_, _, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "Billing"})

	require.Error(t, err)
	assert.Empty(t, sink.types())
	assert.Empty(t, w.dynamicClients(t))
}

func TestAudit_APublicClientIsRegisteredWithoutASecretAndSaysSo(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)
	sink := &recordingEvent{}
	w.svc.event = sink

	_, _, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "SPA", TokenEndpointAuthMethod: model.AuthMethodNone})

	require.NoError(t, err)
	assert.Equal(t, "false", sink.only(t, model.DynamicClientRegisteredEvent).Details["confidential"])
}
