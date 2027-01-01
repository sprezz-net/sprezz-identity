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

func TestAudit_AnUnknownAccountIsAnonymousAndSaysSoInTheReason(t *testing.T) {
	f, sink := newAuditedLocalAuth(t)
	f.storage.GetUserIdentityByIdentifierMock.Return(nil, port.ErrUserProfileNotFound)
	f.crypto.CompareAgainstDummyMock.Expect("pw").Return()

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	require.ErrorIs(t, err, port.ErrInvalidCredentials)
	e := sink.only(t, model.SignOnFailedEvent)
	assert.Equal(t, model.AuditActorAnonymous, e.Actor.Kind)
	assert.Empty(t, e.Actor.ID, "nobody is named for an account that does not exist")
	assert.Equal(t, auditReasonUnknownAccount, e.Reason)
}

func TestAudit_ABusyNodeIsNotReportedAsAFailedSignOn(t *testing.T) {
	f, sink := newAuditedLocalAuth(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash"}, nil)
	f.crypto.CompareCredentialMock.Return(false, port.ErrBusy)

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	require.ErrorIs(t, err, port.ErrBusy)
	assert.Empty(t, sink.types())
}

func TestAudit_ASuccessfulSignOnIsPublishedAndCarriesTheSourceOfTheRequest(t *testing.T) {
	f, sink := newAuditedLocalAuth(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash"}, nil)
	f.crypto.CompareCredentialMock.Return(true, nil)
	f.storage.GetUserProfileByIDMock.Return(&model.UserProfile{ID: f.userID, LifecycleState: model.LifecycleActivated}, nil)
	f.storage.TrackUserLoginMock.Return(nil)
	ctx := port.WithRequestSource(context.Background(), port.RequestSource{IP: "203.0.113.7", UserAgent: "ua"})

	_, err := f.svc.AuthenticateLocalCredentials(ctx, f.cmd)

	require.NoError(t, err)
	e := sink.only(t, model.SignOnEvent)
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, "203.0.113.7", e.Source.IP)
	assert.NotEqual(t, uuid.Nil, e.EventID)
}

func TestAudit_AServiceWithoutASinkStillWorks(t *testing.T) {
	f := newLocalAuthFixture(t)
	f.storage.GetUserIdentityByIdentifierMock.Return(nil, port.ErrUserProfileNotFound)
	f.crypto.CompareAgainstDummyMock.Expect("pw").Return()

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	assert.ErrorIs(t, err, port.ErrInvalidCredentials)
}

func TestAudit_APublicClientWithoutPKCEIsPublishedWithTheClientAndNotAnythingItSent(t *testing.T) {
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	w.pkceProfile(t, true, false)

	_, err := w.authorize("", "")

	require.NoError(t, err)
	e := sink.only(t, model.PublicClientWithoutPKCEEvent)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, w.tenant.ID, e.TenantID)
	assert.Equal(t, w.tenant.Domain, e.TenantDomain)
	assert.Equal(t, model.AuditSeverityWarning, e.Severity)
}

func TestAudit_ARequestRefusedForItsPKCEIsPublishedAndNotAsAnUnprotectedClient(t *testing.T) {
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	w.pkceProfile(t, true, true)

	_, err := w.authorize("", "")

	require.ErrorIs(t, err, port.ErrInvalidRequest)
	assert.Equal(t, []model.AuditEventType{model.PKCEValidationFailedEvent}, sink.types())
	assert.Equal(t, model.AuditOutcomeDenied, sink.only(t, model.PKCEValidationFailedEvent).Outcome)
}

func TestAudit_AClientThatUsesPKCEPublishesNothing(t *testing.T) {
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	w.pkceProfile(t, true, true)

	_, err := w.authorize(pkceChallenge, "S256")

	require.NoError(t, err)
	assert.Equal(t, []model.AuditEventType{model.RequestAuthorizationCodeEvent}, sink.types(), "a client that uses PKCE is a code that was issued, and no PKCE event")
}

func TestAudit_ADPoPRefusalIsPublishedButAServerFailureIsNot(t *testing.T) {
	sink := &recordingEvent{}
	svc := &OAuthService{event: sink}
	tenantID := uuid.New()

	refused := invalidDPoPProof("htm does not match the method of the request")
	require.ErrorIs(t, svc.auditDPoPRefusal(context.Background(), tenantID, "idp.example.com", refused), port.ErrInvalidDPoPProof)
	broken := assert.AnError
	require.ErrorIs(t, svc.auditDPoPRefusal(context.Background(), tenantID, "idp.example.com", broken), broken)
	require.NoError(t, svc.auditDPoPRefusal(context.Background(), tenantID, "idp.example.com", nil))

	e := sink.only(t, model.DPoPProofRejectedEvent)
	assert.Equal(t, tenantID, e.TenantID)
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.Equal(t, "invalid_dpop_proof", e.Reason)
}
