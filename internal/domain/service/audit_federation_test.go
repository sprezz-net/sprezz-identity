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

// callbackWorld is a federation service over strict mocks, with a sink, and a callback that gets as far as each test lets it.
type callbackWorld struct {
	svc      *FederationService
	storage  *portmock.StorageMock
	fed      *portmock.FederationClientMock
	crypto   *portmock.CryptoMock
	clock    *portmock.MockClock
	sink     *recordingEvent
	tenant   uuid.UUID
	provider model.IdentityProvider
	flow     uuid.UUID
	userID   uuid.UUID
}

const upstreamSecretEmail = "secret.person@upstream.example.org"

func newCallbackWorld(t *testing.T) *callbackWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	clock := portmock.NewMockClock(time.Now())
	crypto := portmock.NewCryptoMock(ctrl)
	fed := portmock.NewFederationClientMock(ctrl)
	idp := NewIdentityProviderService(storage, portmock.NewAdminStorageMock(ctrl), crypto, clock, nil)
	w := &callbackWorld{
		storage: storage, fed: fed, crypto: crypto, clock: clock, sink: &recordingEvent{},
		tenant: uuid.New(), flow: uuid.New(), userID: uuid.New(),
		provider: model.IdentityProvider{
			ID: uuid.New(), Alias: "corp-sso", Enabled: true, PartitionID: 2,
			Config: model.IdentityProviderConfig{ClientID: "c", TokenEndpoint: "https://idp/token", JwksURI: "https://idp/keys"},
		},
	}
	w.svc = NewFederationService(storage, fed, crypto, clock, idp, NewOAuthValidatorService(idp)).WithEvent(w.sink)
	return w
}

func (w *callbackWorld) handshake(expires time.Duration) {
	w.storage.GetAndConsumeOutboundHandshakeMock.Return(&model.OutboundHandshakeSession{
		ID: "the-state", TenantID: w.tenant, PartitionID: 2, IdentityProviderID: w.provider.ID, SessionID: w.flow,
		ExpiresAt: w.clock.Now().Add(expires), CallbackURI: "https://callback", TargetURI: "https://target",
	}, nil)
}

func (w *callbackWorld) providerFound() {
	w.storage.GetIdentityProviderByUUIDMock.Return(&w.provider, nil)
}

func (w *callbackWorld) tokensTraded() {
	w.fed.ExchangeAuthorizationCodeMock.Return(&port.UpstreamTokenSet{AccessToken: "upstream-access-token", IDToken: "upstream-id-token", ExpiresIn: 3600}, nil)
}

func (w *callbackWorld) claims(c map[string]any) {
	w.crypto.VerifyExternalTokenWithProviderMock.Return(c, nil)
}

func (w *callbackWorld) callback() error {
	_, err := w.svc.ExecuteFederatedCallback(context.Background(), port.FederatedCallbackCommand{
		TenantID: w.tenant, IncomingState: "the-state", IncomingCode: "the-code", FlowSessionIDs: []uuid.UUID{w.flow},
	})
	return err
}

func (w *callbackWorld) failed(t *testing.T) port.AuditEvent {
	t.Helper()
	e := w.sink.only(t, model.FederatedSignOnFailedEvent)
	assert.Equal(t, w.tenant, e.TenantID)
	assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
	assert.Equal(t, "federated", e.Details["method"])
	return e
}

func TestAudit_AReplayedOrForgedCallbackIsAFederatedFailureWithNoProvider(t *testing.T) {
	w := newCallbackWorld(t)
	w.storage.GetAndConsumeOutboundHandshakeMock.Return(nil, port.ErrSessionNotFound)

	err := w.callback()

	require.ErrorIs(t, err, port.ErrFederationStateInvalid)
	require.ErrorIs(t, err, port.ErrSessionNotFound, "the error of the answer is as before")
	e := w.failed(t)
	assert.Equal(t, "state_invalid", e.Reason)
	assert.Equal(t, model.AuditActorAnonymous, e.Actor.Kind)
	assert.NotContains(t, e.Details, "provider_id", "nothing is known of the provider yet")
}

func TestAudit_AnExpiredCallbackNamesNothingButTheReason(t *testing.T) {
	w := newCallbackWorld(t)
	w.handshake(-time.Minute)

	err := w.callback()

	require.ErrorIs(t, err, port.ErrFederationStateExpired)
	assert.Equal(t, "state_expired", w.failed(t).Reason)
}

func TestAudit_AProviderThatIsGoneOrSwitchedOffIsProviderUnavailable(t *testing.T) {
	t.Run("not found", func(t *testing.T) {
		w := newCallbackWorld(t)
		w.handshake(time.Minute)
		w.storage.GetIdentityProviderByUUIDMock.Return(nil, port.ErrIdentityProviderNotFound)

		err := w.callback()

		require.ErrorIs(t, err, port.ErrFederationProviderUnavailable)
		assert.Equal(t, "provider_unavailable", w.failed(t).Reason)
	})
	t.Run("switched off names the provider", func(t *testing.T) {
		w := newCallbackWorld(t)
		w.provider.Enabled = false
		w.handshake(time.Minute)
		w.providerFound()

		err := w.callback()

		require.ErrorIs(t, err, port.ErrFederationProviderUnavailable)
		e := w.failed(t)
		assert.Equal(t, w.provider.ID.String(), e.Details["provider_id"])
		assert.Equal(t, "corp-sso", e.Details["provider"])
	})
}

func TestAudit_AFailedTokenExchangeAndABadIDTokenHaveTheirOwnReasons(t *testing.T) {
	t.Run("exchange", func(t *testing.T) {
		w := newCallbackWorld(t)
		w.handshake(time.Minute)
		w.providerFound()
		w.fed.ExchangeAuthorizationCodeMock.Return(nil, errors.New("upstream said 500 for code the-code"))

		err := w.callback()

		require.ErrorIs(t, err, port.ErrFederationTokenExchangeFailed)
		e := w.failed(t)
		assert.Equal(t, "token_exchange_failed", e.Reason)
		assert.NotContains(t, e.Reason, "the-code", "what the provider said is in the log and not in the event")
	})
	t.Run("signature", func(t *testing.T) {
		w := newCallbackWorld(t)
		w.handshake(time.Minute)
		w.providerFound()
		w.tokensTraded()
		w.crypto.VerifyExternalTokenWithProviderMock.Return(nil, errors.New("bad signature"))

		err := w.callback()

		require.ErrorIs(t, err, port.ErrFederationAssertionInvalid)
		assert.Equal(t, "assertion_invalid", w.failed(t).Reason)
	})
}

func TestAudit_AMissingSubjectOrEmailIsAnInvalidAssertion(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"no subject": {"email": upstreamSecretEmail},
		"no email":   {"sub": "upstream-subject-1"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newCallbackWorld(t)
			w.handshake(time.Minute)
			w.providerFound()
			w.tokensTraded()
			w.claims(claims)
			if _, hasSubject := claims["sub"]; hasSubject { // without a subject the lookup is never made
				w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(nil, port.ErrSessionNotFound)
			}

			err := w.callback()

			require.ErrorIs(t, err, port.ErrFederationAssertionInvalid)
			assert.Equal(t, "assertion_invalid", w.failed(t).Reason)
		})
	}
}

func TestAudit_AnUnverifiedEmailAndAnUnknownAccountHaveTheirOwnReasons(t *testing.T) {
	t.Run("unverified", func(t *testing.T) {
		w := newCallbackWorld(t)
		w.handshake(time.Minute)
		w.providerFound()
		w.tokensTraded()
		w.claims(map[string]any{"sub": "s", "email": upstreamSecretEmail, "email_verified": false})
		w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(nil, port.ErrSessionNotFound)

		require.ErrorIs(t, w.callback(), port.ErrFederationEmailUnverified)
		assert.Equal(t, "email_unverified", w.failed(t).Reason)
	})
	t.Run("no matching account, and the provider may not create one", func(t *testing.T) {
		w := newCallbackWorld(t)
		w.handshake(time.Minute)
		w.providerFound()
		w.tokensTraded()
		w.claims(map[string]any{"sub": "s", "email": upstreamSecretEmail, "email_verified": true})
		w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(nil, port.ErrSessionNotFound)
		w.storage.FindProfileByEmailMock.Return(nil, port.ErrUserProfileNotFound)

		require.ErrorIs(t, w.callback(), port.ErrFederationNoMatchingAccount)
		assert.Equal(t, "no_matching_account", w.failed(t).Reason)
	})
}

// An account that the provider vouched for and that is not allowed in is named, because the account is known by then.
func TestAudit_AnAccountThatMayNotSignInIsNamedAndHasTheReasonOfTheAccount(t *testing.T) {
	tests := []struct {
		name    string
		profile model.UserProfile
		reason  string
	}{
		{"blocked", model.UserProfile{Blocked: true, LifecycleState: model.LifecycleActivated}, "account_blocked"},
		{"awaiting approval", model.UserProfile{LifecycleState: model.LifecycleRequested}, "account_approval_pending"},
		{"not activated", model.UserProfile{LifecycleState: model.LifecycleCreated}, "account_not_activated"},
		{"deactivated", model.UserProfile{LifecycleState: model.LifecycleDeactivated}, "account_deactivated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newCallbackWorld(t)
			w.handshake(time.Minute)
			w.providerFound()
			w.tokensTraded()
			w.claims(map[string]any{"sub": "s", "email": upstreamSecretEmail, "email_verified": true})
			w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(&model.UserIdentity{UserProfileID: w.userID}, nil)
			profile := tt.profile
			profile.ID = w.userID
			w.storage.GetUserProfileByIDMock.Return(&profile, nil)
			w.storage.TrackUserLoginMock.Return(nil)

			require.Error(t, w.callback())

			e := w.failed(t)
			assert.Equal(t, tt.reason, e.Reason)
			assert.Equal(t, model.AuditActorUser, e.Actor.Kind)
			assert.Equal(t, w.userID.String(), e.Actor.ID)
		})
	}
}

// The provider's data about a person is not the trail's: not the email, not the subject, not a token, not the state or the code.
func TestAudit_AFailedFederatedSignInHoldsNothingThatTheProviderOrTheBrowserSent(t *testing.T) {
	w := newCallbackWorld(t)
	w.handshake(time.Minute)
	w.providerFound()
	w.tokensTraded()
	w.claims(map[string]any{"sub": "upstream-subject-1", "email": upstreamSecretEmail, "email_verified": true})
	w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(&model.UserIdentity{UserProfileID: w.userID}, nil)
	w.storage.GetUserProfileByIDMock.Return(&model.UserProfile{ID: w.userID, Blocked: true}, nil)
	w.storage.TrackUserLoginMock.Return(nil)

	require.Error(t, w.callback())

	e := w.failed(t)
	for _, v := range append([]string{e.Reason, e.Actor.ID, e.ClientID}, mapValues(e.Details)...) {
		assert.NotContains(t, v, upstreamSecretEmail)
		assert.NotContains(t, v, "upstream-subject-1")
		assert.NotContains(t, v, "upstream-access-token")
		assert.NotContains(t, v, "upstream-id-token")
		assert.NotContains(t, v, "the-state")
		assert.NotContains(t, v, "the-code")
	}
}

// A fault of the storage is not somebody failing to sign in, and a reason is not made up for it.
func TestAudit_AFaultOfTheStorageIsNotAFederatedFailure(t *testing.T) {
	sink := &recordingEvent{}
	svc := &FederationService{event: sink}

	svc.auditFederatedFailure(context.Background(), port.FederatedCallbackCommand{}, &federatedTrace{}, assert.AnError)

	assert.Empty(t, sink.types())
	assert.Empty(t, federatedFailureReason(assert.AnError))
}

func TestAudit_AFederatedCallbackThatSucceedsPublishesNothingItself(t *testing.T) {
	w := newCallbackWorld(t)
	w.handshake(time.Minute)
	w.providerFound()
	w.tokensTraded()
	w.claims(map[string]any{"sub": "s", "email": upstreamSecretEmail, "email_verified": true})
	w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(&model.UserIdentity{UserProfileID: w.userID}, nil)
	w.storage.GetUserProfileByIDMock.Return(&model.UserProfile{ID: w.userID, LifecycleState: model.LifecycleActivated}, nil)
	w.storage.TrackUserLoginMock.Return(nil)
	w.storage.SaveFederatedSessionMock.Return(nil)

	require.NoError(t, w.callback())

	assert.Empty(t, w.sink.types(), "the success is published when the session exists")
}

func TestAudit_AFederatedFailureIsNoisyAndASuccessIsNot(t *testing.T) {
	assert.Equal(t, model.AuditRetentionNoisy, model.FederatedSignOnFailedEvent.RetentionClass())
	assert.Equal(t, model.AuditRetentionStandard, model.FederatedSignOnEvent.RetentionClass())
}

func TestAudit_AFederationServiceWithoutASinkStillRefuses(t *testing.T) {
	w := newCallbackWorld(t)
	w.svc.event = nil
	w.storage.GetAndConsumeOutboundHandshakeMock.Return(nil, port.ErrSessionNotFound)

	require.ErrorIs(t, w.callback(), port.ErrFederationStateInvalid)
}
