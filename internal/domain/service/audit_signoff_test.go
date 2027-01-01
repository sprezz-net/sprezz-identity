package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditedLogout(t *testing.T) (*logoutFixture, *recordingEvent) {
	t.Helper()
	f := newPartnerFixture(t)
	sink := &recordingEvent{}
	f.svc.event = sink
	return f, sink
}

// ---- the end-session endpoint ----

// A sign-off is published once the session is ended, for the person who signed off, with the ID of the session that ties it to
// the sign-on and the tokens, and the way the request reached the server.
func TestAudit_ASignOffIsPublishedForTheSessionThatWasEnded(t *testing.T) {
	f, sink := auditedLogout(t)
	active := testSession(f.tenantID, 0)
	f.sso.RevokeSessionMock.Expect(minimock.AnyContext, f.tenantID, active.ID).Return(nil)

	f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, Confirmed: true})

	e := sink.only(t, model.SignOffEvent)
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, f.tenantID, e.TenantID)
	assert.Equal(t, "idp.example.com", e.TenantDomain)
	assert.Equal(t, model.AuditActorUser, e.Actor.Kind)
	assert.Equal(t, active.UserProfileID.String(), e.Actor.ID)
	assert.Equal(t, active.ID.String(), e.Details["session_id"])
	assert.Equal(t, "end_session", e.Details["via"])
	assert.Equal(t, "true", e.Details["confirmed"])
	assert.Empty(t, e.Reason)
}

// The client of a sign-off is the audience of a verified hint. A client_id the request chose to send is not recorded as the
// client that signed the person off.
func TestAudit_ASignOffNamesTheClientOfAVerifiedHintAndNotTheOneTheRequestClaims(t *testing.T) {
	t.Run("verified hint", func(t *testing.T) {
		f, sink := auditedLogout(t)
		active := testSession(f.tenantID, 0)
		f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": active.ID.String(), "sub": active.UserProfileID.String(), "aud": "shop"}, nil)
		f.sso.RevokeSessionMock.Return(nil)

		f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, IDTokenHint: "hint"})

		e := sink.only(t, model.SignOffEvent)
		assert.Equal(t, "shop", e.ClientID)
		assert.Equal(t, "true", e.Details["hint_owns_session"])
	})
	t.Run("a client_id alone", func(t *testing.T) {
		f, sink := auditedLogout(t)
		active := testSession(f.tenantID, 0)
		f.sso.RevokeSessionMock.Return(nil)

		f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, ClientID: "partner", Confirmed: true})

		e := sink.only(t, model.SignOffEvent)
		assert.Empty(t, e.ClientID, "nobody vouched for it")
		assert.Equal(t, "false", e.Details["hint_owns_session"])
	})
}

// A request that still has to be answered by the person ended nothing, so it is no sign-off.
func TestAudit_AQuestionThatIsNotAnsweredYetIsNotASignOff(t *testing.T) {
	f, sink := auditedLogout(t)

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: testSession(f.tenantID, 0), ClientID: "shop"})

	require.True(t, res.ConfirmationRequired)
	assert.Empty(t, sink.types())
}

// Nobody was signed in: there is no session and no person, so there is nothing to record.
func TestAudit_ALogoutWithNoSessionIsNotASignOff(t *testing.T) {
	f, sink := auditedLogout(t)

	f.askedFor(t, port.LogoutRequestCommand{Confirmed: true})

	assert.Empty(t, sink.types())
}

// The person believes they are signed out, and the session is still there. That is a failed sign-off, with a warning.
func TestAudit_ASessionThatCouldNotBeEndedIsAFailedSignOffWithAWarning(t *testing.T) {
	f, sink := auditedLogout(t)
	active := testSession(f.tenantID, 0)
	f.sso.RevokeSessionMock.Return(errors.New("connection reset"))

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, Confirmed: true})

	assert.True(t, res.HasCookieIntent, "the answer is as before: the cookie is cleared whatever happened")
	e := sink.only(t, model.SignOffEvent)
	assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
	assert.Equal(t, model.AuditSeverityWarning, e.Severity)
	assert.Equal(t, "session_not_ended", e.Reason)
	assert.NotContains(t, e.Reason, "connection reset", "what the storage said is in the log")
}

// A hint or a cookie with a session ID that is not an ID ended nothing.
func TestAudit_ASessionIDThatIsNotAnIDIsNotASuccessfulSignOff(t *testing.T) {
	f, sink := auditedLogout(t)
	f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": "not-a-uuid", "sub": uuid.NewString(), "aud": "shop"}, nil)

	f.askedFor(t, port.LogoutRequestCommand{IDTokenHint: "hint", Confirmed: true})

	e := sink.only(t, model.SignOffEvent)
	assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
}

// The hint is a credential of sorts: it is never in the event.
func TestAudit_ASignOffHoldsNoHintAndNoCookie(t *testing.T) {
	f, sink := auditedLogout(t)
	active := testSession(f.tenantID, 0)
	f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": active.ID.String(), "sub": active.UserProfileID.String(), "aud": "shop"}, nil)
	f.sso.RevokeSessionMock.Return(nil)

	f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, IDTokenHint: "the-secret-id-token-hint", State: "the-relying-party-state"})

	e := sink.only(t, model.SignOffEvent)
	for _, v := range append([]string{e.Reason, e.ClientID, e.Actor.ID}, mapValues(e.Details)...) {
		assert.NotContains(t, v, "the-secret-id-token-hint")
		assert.NotContains(t, v, "the-relying-party-state")
	}
}

func TestAudit_ASignOffIsAStandardEventAndNotANoisyOne(t *testing.T) {
	assert.Equal(t, model.AuditRetentionStandard, model.SignOffEvent.RetentionClass())
	assert.Equal(t, model.AuditRetentionStandard, model.SessionRevokedEvent.RetentionClass())
}

// ---- the sign-off of the console, now in the domain ----

type consoleSignOffFixture struct {
	svc     *AdminLogonService
	storage *portmock.StorageMock
	sink    *recordingEvent
	cmd     port.AdminLogoutCommand
}

func newConsoleSignOffFixture(t *testing.T) *consoleSignOffFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	sink := &recordingEvent{}
	svc := NewAdminLogonService(storage, nil, nil, nil, nil, portmock.NewFederatedLoginUseCaseMock(ctrl), portmock.NewMockClock(time.Now()), "local", "admin.com").WithEvent(sink)
	cmd := port.AdminLogoutCommand{
		TenantID: uuid.New(), PartitionID: testAdminPartitionID, SessionID: uuid.New(), UserProfileID: uuid.New(),
		PostLogoutURI: "https://tenant.example.com/admin",
	}
	storage.ResolveTenantByUUIDMock.Optional().Return(&model.Tenant{ID: cmd.TenantID, Domain: "tenant.example.com", IsActive: false}, nil)
	return &consoleSignOffFixture{svc: svc, storage: storage, sink: sink, cmd: cmd}
}

// A console sign-off ends the provider's session, forgets its tokens, ends the console session and is published, for a tenant
// that is inactive too: signing out only reduces access.
func TestAudit_ASignOffOfTheConsoleEndsBothSessionsAndIsPublished(t *testing.T) {
	f := newConsoleSignOffFixture(t)
	federated := &model.FederatedSession{IdentityProviderID: uuid.New(), UpstreamIDToken: "id-token-123"}
	f.storage.GetFederatedSessionByLocalSessionIDMock.Return(federated, nil)
	f.storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, nil), nil)
	f.storage.DeleteFederatedSessionMock.Return(nil)
	f.storage.DeleteSSOSessionMock.Expect(minimock.AnyContext, f.cmd.TenantID, f.cmd.SessionID).Return(nil)

	target, err := f.svc.EndAdminSession(context.Background(), f.cmd)

	require.NoError(t, err)
	assert.Contains(t, target, "https://admin.com/oauth/logout")
	e := f.sink.only(t, model.SignOffEvent)
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, f.cmd.UserProfileID.String(), e.Actor.ID)
	assert.Equal(t, f.cmd.SessionID.String(), e.Details["session_id"])
	assert.Equal(t, "console", e.Details["via"])
	assert.Equal(t, "tenant.example.com", e.TenantDomain)
	assert.NotContains(t, e.Details["session_id"], "id-token-123")
}

// The provider calls the console from a frame when its own session ended. It is a sign-off too, by another way, and it is never
// sent on, so that it cannot loop.
func TestAudit_ATheProvidersFrontChannelCallEndsTheConsoleSessionAndIsNotSentOn(t *testing.T) {
	f := newConsoleSignOffFixture(t)
	f.cmd.FrontChannel = true
	f.storage.DeleteSSOSessionMock.Return(nil) // strict: the stored tokens are not touched, so nothing else is called

	target, err := f.svc.EndAdminSession(context.Background(), f.cmd)

	require.NoError(t, err)
	assert.Empty(t, target)
	assert.Equal(t, "front_channel", f.sink.only(t, model.SignOffEvent).Details["via"])
}

func TestAudit_AConsoleSessionThatCouldNotBeEndedIsAFailedSignOffAndStillSendsThePersonOn(t *testing.T) {
	f := newConsoleSignOffFixture(t)
	federated := &model.FederatedSession{IdentityProviderID: uuid.New(), UpstreamIDToken: "id-token-123"}
	f.storage.GetFederatedSessionByLocalSessionIDMock.Return(federated, nil)
	f.storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, nil), nil)
	f.storage.DeleteFederatedSessionMock.Return(nil)
	f.storage.DeleteSSOSessionMock.Return(errors.New("connection reset"))

	target, err := f.svc.EndAdminSession(context.Background(), f.cmd)

	require.Error(t, err)
	assert.NotEmpty(t, target, "the person is sent on whatever happened: the error is for the log")
	e := f.sink.only(t, model.SignOffEvent)
	assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
	assert.Equal(t, "session_not_ended", e.Reason)
}

// A fault while looking for the provider's session does not stop the console session from being ended.
func TestAudit_AFaultAtTheProviderStillEndsTheConsoleSession(t *testing.T) {
	f := newConsoleSignOffFixture(t)
	f.storage.GetFederatedSessionByLocalSessionIDMock.Return(nil, errors.New("db down"))
	f.storage.DeleteSSOSessionMock.Expect(minimock.AnyContext, f.cmd.TenantID, f.cmd.SessionID).Return(nil)

	target, err := f.svc.EndAdminSession(context.Background(), f.cmd)

	require.Error(t, err)
	assert.Empty(t, target)
	assert.Equal(t, model.AuditOutcomeSuccess, f.sink.only(t, model.SignOffEvent).Outcome, "the console session was ended")
}

func TestAudit_AConsoleSignOffWithoutASinkStillSignsOut(t *testing.T) {
	f := newConsoleSignOffFixture(t)
	f.svc.event = nil
	f.storage.DeleteSSOSessionMock.Return(nil)
	f.cmd.FrontChannel = true

	_, err := f.svc.EndAdminSession(context.Background(), f.cmd)

	require.NoError(t, err)
}

// ---- a session ended by the server ----

// A refresh token that is used twice ends the session of its family. The server did it, and the person did not ask for it, so
// it is a revoked session with a warning, and it says why.
func TestAudit_ASessionEndedBecauseATokenWasReusedIsARevokedSession(t *testing.T) {
	ctrl := minimock.NewController(t)
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	sso.RevokeSessionMock.Optional().Return(nil)
	w.svc.ssoUseCase = sso
	first := w.signIn("openid", "offline_access")
	sessionID := claimsOf(t, first.AccessToken)["sid"].(string)
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)

	_, err = w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	e := sink.only(t, model.SessionRevokedEvent)
	assert.Equal(t, "token_reuse", e.Reason)
	assert.Equal(t, model.AuditSeverityWarning, e.Severity)
	assert.Equal(t, model.AuditActorSystem, e.Actor.Kind)
	assert.Equal(t, sessionID, e.Details["session_id"])
	assert.NotEmpty(t, e.Target.ID)
	assert.Len(t, sink.ofTypeIn(model.RefreshTokenReuseDetectedEvent), 1, "the reuse has its own event as before")
}

// A session that the server could not end is not a revoked session: the reuse event says so (session_ended=false).
func TestAudit_ASessionThatCouldNotBeEndedAfterAReuseIsNotPublishedAsRevoked(t *testing.T) {
	ctrl := minimock.NewController(t)
	w := newRefreshWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	sso.RevokeSessionMock.Optional().Return(errors.New("connection reset"))
	w.svc.ssoUseCase = sso
	first := w.signIn("openid", "offline_access")
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)

	_, err = w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.Empty(t, sink.ofTypeIn(model.SessionRevokedEvent))
	assert.Equal(t, "false", sink.only(t, model.RefreshTokenReuseDetectedEvent).Details["session_ended"])
}
