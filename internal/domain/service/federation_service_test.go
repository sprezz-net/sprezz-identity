package service

import (
	"context"
	"net/url"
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

func TestFederationService_InitiateFederatedLogin_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	fedClient := portmock.NewFederationClientMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idp := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	validator := NewOAuthValidatorService(idp)

	svc := NewFederationService(storage, fedClient, crypto, clock, idp, validator)

	tenantUUID := uuid.New()
	providerUUID := uuid.New()

	storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantUUID, providerUUID).Return(&model.IdentityProvider{
		ID:          providerUUID,
		Enabled:     true,
		PartitionID: 1,
		Config: model.IdentityProviderConfig{
			DiscoveryEndpoint: "https://external-idp.com/.well-known/openid-configuration",
			ClientID:          "client-abc",
			Scopes:            []string{"openid", "profile"},
		},
	}, nil)

	fedClient.FetchOIDCDiscoveryMetadataMock.Expect(minimock.AnyContext, "https://external-idp.com/.well-known/openid-configuration").Return(&model.OIDCDiscoveryMetadata{
		AuthorizationEndpoint: "https://external-idp.com/oauth/authorize",
		TokenEndpoint:         "https://external-idp.com/oauth/token",
		JwksURI:               "https://external-idp.com/jwks.json",
	}, nil)

	flowSessionID := uuid.New()
	storage.SaveOutboundHandshakeMock.Set(func(ctx context.Context, session model.OutboundHandshakeSession) error {
		require.Equal(t, flowSessionID, session.SessionID, "the handshake is bound to the browser that starts it")
		return nil
	})

	cmd := port.InitiateFederatedLoginCommand{
		TenantID:           tenantUUID,
		IdentityProviderID: providerUUID,
		ClientID:           "client-abc",
		RequestedScopes:    []string{"openid", "profile"},
		LocalCallbackURI:   "https://callback",
		FinalTargetURI:     "https://final",
		FlowSessionID:      flowSessionID,
	}

	resp, err := svc.InitiateFederatedLogin(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.TargetRedirectURL == "" {
		t.Error("expected non-empty target redirect URL")
	}
}

func TestFederationService_ExecuteFederatedCallback_JITProvisioning(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	fedClient := portmock.NewFederationClientMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idp := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	validator := NewOAuthValidatorService(idp)

	svc := NewFederationService(storage, fedClient, crypto, clock, idp, validator)

	tenantUUID := uuid.New()
	providerUUID := uuid.New()
	stateToken := "state-123"
	flowSessionID := uuid.New()

	// 1. Mock Outbound Handshake Session
	storage.GetAndConsumeOutboundHandshakeMock.Expect(minimock.AnyContext, tenantUUID, stateToken, []uuid.UUID{flowSessionID}).Return(&model.OutboundHandshakeSession{
		SessionID:          flowSessionID,
		ID:                 stateToken,
		TenantID:           tenantUUID,
		PartitionID:        2,
		IdentityProviderID: providerUUID,
		ExpiresAt:          now.Add(10 * time.Minute),
		CallbackURI:        "https://callback",
		TargetURI:          "https://target",
	}, nil)

	// 2. Mock Identity Provider
	storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantUUID, providerUUID).Return(&model.IdentityProvider{
		ID:          providerUUID,
		Enabled:     true,
		PartitionID: 2,
		Config: model.IdentityProviderConfig{
			ClientID:          "client-abc",
			TokenEndpoint:     "https://idp.com/token",
			JwksURI:           "https://idp.com/keys",
			AutoProvisionUser: true,
			AutoVerifyEmail:   true,
		},
	}, nil)

	// 3. Mock Exchange Code for Tokens
	fedClient.ExchangeAuthorizationCodeMock.Set(func(ctx context.Context, tokenEndpoint string, params port.OutboundOIDCParams, code string, codeVerifier string) (*port.UpstreamTokenSet, error) {
		return &port.UpstreamTokenSet{
			AccessToken: "access-token-123",
			IDToken:     "id-token-123",
			ExpiresIn:   3600,
		}, nil
	})

	// 4. Mock Verify External Token
	crypto.VerifyExternalTokenWithProviderMock.Expect(minimock.AnyContext, "id-token-123", "https://idp.com/keys", "").Return(map[string]any{
		"sub":            "upstream-sub-123",
		"email":          "jit-admin@example.com",
		"email_verified": true,
		"name":           "JIT Administrator",
	}, nil)

	// 5. Mock Resolve Tenant
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(&model.Tenant{
		ID:       tenantUUID,
		Name:     "Test Tenant",
		IsActive: true,
	}, nil)

	// 6. Mock GetUserIdentityByProviderAndExternalID -> return not found to trigger Strategy B
	storage.GetUserIdentityByProviderAndExternalIDMock.Expect(minimock.AnyContext, tenantUUID, int64(2), providerUUID, "upstream-sub-123").Return(nil, port.ErrSessionNotFound)

	// 7. Mock FindProfileByEmail -> return user profile not found to trigger JIT creation
	storage.FindProfileByEmailMock.Expect(minimock.AnyContext, tenantUUID, int64(2), "jit-admin@example.com").Return(nil, port.ErrUserProfileNotFound)

	// 8. Mock SaveUserProfile -> expect newly JIT created profile
	storage.SaveUserProfileMock.Set(func(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
		if profile.Email != "jit-admin@example.com" {
			t.Errorf("expected JIT profile email 'jit-admin@example.com', got '%s'", profile.Email)
		}
		if !profile.EmailVerified {
			t.Error("expected JIT profile to be email verified")
		}
		if profile.Name != "JIT Administrator" {
			t.Errorf("expected JIT profile display name 'JIT Administrator', got '%s'", profile.Name)
		}
		return nil
	})

	// 9. Mock TrackUserLogin
	storage.TrackUserLoginMock.Set(func(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error {
		if tenantID != tenantUUID {
			t.Errorf("expected TrackUserLogin tenantID '%s', got '%s'", tenantUUID, tenantID)
		}
		if partitionID != 2 {
			t.Errorf("expected TrackUserLogin partitionID '2', got '%d'", partitionID)
		}
		if externalSub != "upstream-sub-123" {
			t.Errorf("expected TrackUserLogin external identity subject 'upstream-sub-123', got '%s'", externalSub)
		}
		return nil
	})

	// 10. Mock SaveFederatedSession
	storage.SaveFederatedSessionMock.Set(func(ctx context.Context, session model.FederatedSession) error {
		return nil
	})

	cmd := port.FederatedCallbackCommand{
		TenantID:       tenantUUID,
		IncomingState:  stateToken,
		IncomingCode:   "code-123",
		FlowSessionIDs: []uuid.UUID{flowSessionID},
	}

	resp, err := svc.ExecuteFederatedCallback(context.Background(), cmd)
	if err != nil {
		t.Fatalf("ExecuteFederatedCallback returned unexpected error: %v", err)
	}

	if resp.UpstreamAccessToken != "access-token-123" {
		t.Errorf("expected UpstreamAccessToken 'access-token-123', got '%s'", resp.UpstreamAccessToken)
	}
}

func TestFederationService_ExecuteFederatedCallback_FailsIfEmailUnverified(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	fedClient := portmock.NewFederationClientMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idp := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	validator := NewOAuthValidatorService(idp)

	svc := NewFederationService(storage, fedClient, crypto, clock, idp, validator)

	tenantUUID := uuid.New()
	providerUUID := uuid.New()
	stateToken := "state-123"
	flowSessionID := uuid.New()

	// 1. Mock Outbound Handshake Session
	storage.GetAndConsumeOutboundHandshakeMock.Expect(minimock.AnyContext, tenantUUID, stateToken, []uuid.UUID{flowSessionID}).Return(&model.OutboundHandshakeSession{
		SessionID:          flowSessionID,
		ID:                 stateToken,
		TenantID:           tenantUUID,
		PartitionID:        2,
		IdentityProviderID: providerUUID,
		ExpiresAt:          now.Add(10 * time.Minute),
		CallbackURI:        "https://callback",
		TargetURI:          "https://target",
	}, nil)

	// 2. Mock Identity Provider
	storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantUUID, providerUUID).Return(&model.IdentityProvider{
		ID:          providerUUID,
		Enabled:     true,
		PartitionID: 2,
		Config: model.IdentityProviderConfig{
			ClientID:          "client-abc",
			TokenEndpoint:     "https://idp.com/token",
			JwksURI:           "https://idp.com/keys",
			AutoProvisionUser: true,
			AutoVerifyEmail:   true,
		},
	}, nil)

	// 3. Mock Exchange Code for Tokens
	fedClient.ExchangeAuthorizationCodeMock.Set(func(ctx context.Context, tokenEndpoint string, params port.OutboundOIDCParams, code string, codeVerifier string) (*port.UpstreamTokenSet, error) {
		return &port.UpstreamTokenSet{
			AccessToken: "access-token-123",
			IDToken:     "id-token-123",
			ExpiresIn:   3600,
		}, nil
	})

	// 4. Mock Verify External Token -> Set email_verified: false!
	crypto.VerifyExternalTokenWithProviderMock.Expect(minimock.AnyContext, "id-token-123", "https://idp.com/keys", "").Return(map[string]any{
		"sub":            "upstream-sub-123",
		"email":          "unverified-admin@example.com",
		"email_verified": false, // Unverified upstream email!
		"name":           "JIT Administrator",
	}, nil)

	// 5. Mock Resolve Tenant
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(&model.Tenant{
		ID:       tenantUUID,
		Name:     "Test Tenant",
		IsActive: true,
	}, nil)

	// 6. Mock GetUserIdentityByProviderAndExternalID -> return not found to trigger Strategy B
	storage.GetUserIdentityByProviderAndExternalIDMock.Expect(minimock.AnyContext, tenantUUID, int64(2), providerUUID, "upstream-sub-123").Return(nil, port.ErrSessionNotFound)

	cmd := port.FederatedCallbackCommand{
		TenantID:       tenantUUID,
		IncomingState:  stateToken,
		IncomingCode:   "code-123",
		FlowSessionIDs: []uuid.UUID{flowSessionID},
	}

	_, err := svc.ExecuteFederatedCallback(context.Background(), cmd)
	if err == nil {
		t.Fatal("expected ExecuteFederatedCallback to return an error, got nil")
	}

	expectedErrorStr := "federation_service: dynamic profile link blocked - external provider email is unverified"
	if err.Error() != expectedErrorStr {
		t.Errorf("expected error '%s', got '%s'", expectedErrorStr, err.Error())
	}
}

// The state of an outbound handshake only redeems for the browser that started it: the storage is asked with the
// pending sessions behind the cookies of the request, and a miss refuses the callback before anything else happens.
func TestFederationService_ExecuteFederatedCallback_RefusesABrowserThatDidNotStartTheFlow(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl) // strict: nothing happens after the refusal
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	clock := portmock.NewMockClock(time.Now())
	idp := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	svc := NewFederationService(storage, portmock.NewFederationClientMock(ctrl), crypto, clock, idp, NewOAuthValidatorService(idp))

	tenantUUID := uuid.New()
	attackerBrowser := uuid.New()
	storage.GetAndConsumeOutboundHandshakeMock.Expect(minimock.AnyContext, tenantUUID, "state-123", []uuid.UUID{attackerBrowser}).
		Return(nil, port.ErrSessionNotFound)

	_, err := svc.ExecuteFederatedCallback(context.Background(), port.FederatedCallbackCommand{
		TenantID: tenantUUID, IncomingState: "state-123", IncomingCode: "code", FlowSessionIDs: []uuid.UUID{attackerBrowser},
	})

	require.ErrorIs(t, err, port.ErrSessionNotFound)
}

func TestFederationService_ExecuteFederatedCallback_ARedeemedButExpiredStateIsRefused(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	fedClient := portmock.NewFederationClientMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	clock := portmock.NewMockClock(time.Now())
	idp := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	svc := NewFederationService(storage, fedClient, crypto, clock, idp, NewOAuthValidatorService(idp))

	tenantUUID, providerUUID, flowSessionID := uuid.New(), uuid.New(), uuid.New()
	storage.GetAndConsumeOutboundHandshakeMock.Expect(minimock.AnyContext, tenantUUID, "state-123", []uuid.UUID{flowSessionID}).Return(&model.OutboundHandshakeSession{
		ID: "state-123", TenantID: tenantUUID, PartitionID: 2, IdentityProviderID: providerUUID, SessionID: flowSessionID,
		ExpiresAt: clock.Now().Add(time.Minute), CallbackURI: "https://callback", TargetURI: "https://target",
	}, nil)
	// An expired handshake stops right after the consume, so the rest of the pipeline is not needed here.
	clock.Advance(2 * time.Minute)

	_, err := svc.ExecuteFederatedCallback(context.Background(), port.FederatedCallbackCommand{
		TenantID: tenantUUID, IncomingState: "state-123", IncomingCode: "code", FlowSessionIDs: []uuid.UUID{flowSessionID},
	})

	require.Error(t, err, "an expired state is refused after it was consumed")
}

// =============================================================================
// Upstream PKCE: what Sprezz sends to a provider it signs in through
// =============================================================================

// upstreamFixture is a federation service over strict mocks and one provider.
type upstreamFixture struct {
	svc      *FederationService
	storage  *portmock.StorageMock
	fed      *portmock.FederationClientMock
	crypto   *portmock.CryptoMock
	provider model.IdentityProvider
	saved    *model.OutboundHandshakeSession
	tenant   uuid.UUID
}

func newUpstreamFixture(t *testing.T, config model.IdentityProviderConfig) *upstreamFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	fed := portmock.NewFederationClientMock(ctrl)
	clock := portmock.NewMockClock(time.Now())
	crypto := portmock.NewCryptoMock(ctrl)
	// The service asks the port for the challenge; what the digest is, is checked where it is computed (the crypto adapter).
	crypto.PKCEChallengeMock.Optional().Set(func(verifier string) string { return "challenge-of-" + verifier })
	idp := NewIdentityProviderService(storage, portmock.NewAdminStorageMock(ctrl), crypto, clock, nil)
	f := &upstreamFixture{
		svc: NewFederationService(storage, fed, crypto, clock, idp, NewOAuthValidatorService(idp)), storage: storage, fed: fed, crypto: crypto,
		tenant:   uuid.New(),
		provider: model.IdentityProvider{ID: uuid.New(), Enabled: true, PartitionID: 1, Config: config},
	}
	storage.GetIdentityProviderByUUIDMock.Return(&f.provider, nil)
	storage.SaveOutboundHandshakeMock.Set(func(_ context.Context, s model.OutboundHandshakeSession) error {
		f.saved = &s
		return nil
	})
	return f
}

func (f *upstreamFixture) initiate() (*port.InitiateFederatedLoginResponse, error) {
	return f.svc.InitiateFederatedLogin(context.Background(), port.InitiateFederatedLoginCommand{
		TenantID: f.tenant, IdentityProviderID: f.provider.ID, ClientID: "c", RequestedScopes: []string{"openid"},
		LocalCallbackURI: "https://callback", FinalTargetURI: "https://final", FlowSessionID: uuid.New(),
	})
}

func (f *upstreamFixture) advertises(methods ...string) {
	f.fed.FetchOIDCDiscoveryMetadataMock.Return(&model.OIDCDiscoveryMetadata{
		AuthorizationEndpoint: "https://up.example.com/authorize", CodeChallengeMethodsSupported: methods,
	}, nil)
}

func queryOf(t *testing.T, redirect string) url.Values {
	t.Helper()
	u, err := url.Parse(redirect)
	require.NoError(t, err)
	return u.Query()
}

func TestFederation_PKCEIsSentWhenTheProviderAdvertisesS256OrTheAdminSwitchedItOn(t *testing.T) {
	tests := []struct {
		name       string
		enabled    bool
		advertised []string
	}{
		{"the admin switched it on", true, nil},
		{"the provider advertises S256", false, []string{"S256"}},
		{"S256 in another case", false, []string{"s256"}},
		{"both", true, []string{"S256"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpstreamFixture(t, model.IdentityProviderConfig{DiscoveryEndpoint: "https://up.example.com/.well-known/openid-configuration", ClientID: "c", PkceEnabled: tc.enabled})
			f.advertises(tc.advertised...)

			resp, err := f.initiate()

			require.NoError(t, err)
			q := queryOf(t, resp.TargetRedirectURL)
			assert.Equal(t, "S256", q.Get("code_challenge_method"), "never plain")
			require.NotNil(t, f.saved)
			require.NotEmpty(t, f.saved.CodeVerifier, "the verifier is kept to redeem the code")
			assert.Equal(t, "challenge-of-"+f.saved.CodeVerifier, q.Get("code_challenge"), "and the challenge is what the port made of it")
		})
	}
}

// The opt-out of finding 7: a provider that cannot handle PKCE is switched off, and then it is not sent any.
func TestFederation_PKCEIsNotSentWhenTheAdminSwitchedItOffAndTheProviderDoesNotAdvertiseIt(t *testing.T) {
	f := newUpstreamFixture(t, model.IdentityProviderConfig{DiscoveryEndpoint: "https://up.example.com/.well-known/openid-configuration", ClientID: "c", PkceEnabled: false})
	f.advertises() // advertises nothing

	resp, err := f.initiate()

	require.NoError(t, err)
	q := queryOf(t, resp.TargetRedirectURL)
	assert.Empty(t, q.Get("code_challenge"))
	assert.Empty(t, q.Get("code_challenge_method"))
	assert.Empty(t, f.saved.CodeVerifier)
}

// A provider that only advertises plain does not get plain: it gets nothing, or S256 where the admin asked for PKCE.
func TestFederation_PlainIsNeverSent(t *testing.T) {
	f := newUpstreamFixture(t, model.IdentityProviderConfig{DiscoveryEndpoint: "https://up.example.com/.well-known/openid-configuration", ClientID: "c", PkceEnabled: false})
	f.advertises("plain")

	resp, err := f.initiate()

	require.NoError(t, err)
	assert.NotEqual(t, "plain", queryOf(t, resp.TargetRedirectURL).Get("code_challenge_method"))
	assert.Empty(t, queryOf(t, resp.TargetRedirectURL).Get("code_challenge"))
}
