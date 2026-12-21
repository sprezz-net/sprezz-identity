package service

import (
	"context"
	"errors"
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

func TestAdminLogonService_InitiateAdminLogon_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	allowTenant(storage)
	fedLogin := portmock.NewFederatedLoginUseCaseMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewAdminLogonService(storage, nil, nil, nil, nil, fedLogin, clock, "local", "admin.com")

	tenantUUID := uuid.New()
	flowSessionID := uuid.New()
	providerUUID := uuid.New()

	allowAdminPartition(storage, tenantUUID)
	storage.GetIdentityProviderByAliasMock.Expect(minimock.AnyContext, tenantUUID, model.AdminSSOAliasName).Return(&model.IdentityProvider{
		ID:          providerUUID,
		IDPType:     model.OpenIDConnectIDPType,
		Alias:       model.AdminSSOAliasName,
		Enabled:     true,
		PartitionID: testAdminPartitionID,
		Issuer:      "https://admin.com",
		Config: model.IdentityProviderConfig{
			ClientID:              "admin_ui",
			AuthorizationEndpoint: "https://auth",
			TokenEndpoint:         "https://token",
		},
	}, nil)

	fedLogin.InitiateFederatedLoginMock.Expect(minimock.AnyContext, port.InitiateFederatedLoginCommand{
		TenantID:           tenantUUID,
		IdentityProviderID: providerUUID,
		ClientID:           "admin_ui",
		RequestedScopes:    []string{"openid", "profile", "email"},
		LocalCallbackURI:   "https://callback",
		FinalTargetURI:     "https://final",
		FlowSessionID:      flowSessionID,
	}).Return(&port.InitiateFederatedLoginResponse{
		TargetRedirectURL: "https://redirect-url",
	}, nil)

	resp, err := svc.InitiateAdminLogon(context.Background(), tenantUUID, flowSessionID, "https://callback", "https://final")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.TargetRedirectURL != "https://redirect-url" {
		t.Errorf("expected redirect URL 'https://redirect-url', got '%s'", resp.TargetRedirectURL)
	}
}

func TestAdminLogonService_InitiateAdminLogon_OnDemandDCR_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	fedClient := portmock.NewFederationClientMock(ctrl)
	fedLogin := portmock.NewFederatedLoginUseCaseMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewAdminLogonService(storage, adminStorage, auth, crypto, fedClient, fedLogin, clock, "local", "admin.com")

	tenantUUID := uuid.New()
	flowSessionID := uuid.New()
	adminTenantUUID := uuid.New()
	providerUUID := uuid.New()

	allowAdminPartition(storage, tenantUUID)
	storage.GetIdentityProviderByAliasMock.Expect(minimock.AnyContext, tenantUUID, model.AdminSSOAliasName).Return(&model.IdentityProvider{
		ID:          providerUUID,
		IDPType:     model.OpenIDConnectIDPType,
		Alias:       model.AdminSSOAliasName,
		Enabled:     true,
		PartitionID: testAdminPartitionID,
		Config: model.IdentityProviderConfig{
			DiscoveryEndpoint: "https://admin.com/.well-known/openid-configuration",
			ClientID:          "", // Triggers DCR!
		},
	}, nil)

	storage.ResolveTenantByDomainMock.Expect(minimock.AnyContext, "admin.com").Return(&model.Tenant{
		ID:       adminTenantUUID,
		Domain:   "admin.com",
		IsActive: true,
	}, nil)

	crypto.SignSoftwareStatementMock.Set(func(ctx context.Context, issuer string, audience string, claims model.SoftwareStatementClaims, issuedAt time.Time, expiresAt time.Time, notBefore time.Time) (string, error) {
		expectedSoftwareID := model.AdminUIProfileName + ";" + model.ConsoleGroupName(tenantUUID)
		if claims.SoftwareID != expectedSoftwareID {
			t.Errorf("expected software ID '%s', got '%s'", expectedSoftwareID, claims.SoftwareID)
		}
		return "signed-statement-jwt", nil
	})

	auth.RegisterDynamicApplicationMock.Set(func(ctx context.Context, tenantID uuid.UUID, payload model.DynamicRegistrationPayload) (*model.Application, string, error) {
		if payload.SoftwareStatement != "signed-statement-jwt" {
			t.Errorf("expected software statement 'signed-statement-jwt', got '%s'", payload.SoftwareStatement)
		}
		return &model.Application{ClientID: "registered-client-id"}, "plaintext-secret", nil
	})

	adminStorage.CreateIdentityProviderMock.Set(func(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) error {
		if provider.Config.ClientID != "registered-client-id" {
			t.Errorf("expected client ID 'registered-client-id', got '%s'", provider.Config.ClientID)
		}
		if provider.Config.ClientSecret != "plaintext-secret" {
			t.Errorf("expected client secret 'plaintext-secret', got '%s'", provider.Config.ClientSecret)
		}
		return nil
	})

	fedClient.FetchOIDCDiscoveryMetadataMock.Expect(minimock.AnyContext, "https://admin.com/.well-known/openid-configuration").Return(&model.OIDCDiscoveryMetadata{
		Issuer:                "https://admin.com",
		AuthorizationEndpoint: "https://admin.com/oauth/authorize",
		TokenEndpoint:         "https://admin.com/oauth/token",
		JwksURI:               "https://admin.com/.well-known/jwks.json",
	}, nil)

	fedLogin.InitiateFederatedLoginMock.Expect(minimock.AnyContext, port.InitiateFederatedLoginCommand{
		TenantID:           tenantUUID,
		IdentityProviderID: providerUUID,
		ClientID:           "admin_ui",
		RequestedScopes:    []string{"openid", "profile", "email"},
		LocalCallbackURI:   "https://callback",
		FinalTargetURI:     "https://final",
		FlowSessionID:      flowSessionID,
	}).Return(&port.InitiateFederatedLoginResponse{
		TargetRedirectURL: "https://admin.com/oauth/authorize?client_id=registered-client-id",
	}, nil)

	resp, err := svc.InitiateAdminLogon(context.Background(), tenantUUID, flowSessionID, "https://callback", "https://final")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.TargetRedirectURL != "https://admin.com/oauth/authorize?client_id=registered-client-id" {
		t.Errorf("expected redirect URL 'https://admin.com/oauth/authorize?client_id=registered-client-id', got '%s'", resp.TargetRedirectURL)
	}
}

func TestAdminLogonService_InitiateAdminLogon_DiscoveryPersist_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	fedClient := portmock.NewFederationClientMock(ctrl)
	fedLogin := portmock.NewFederatedLoginUseCaseMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewAdminLogonService(storage, adminStorage, auth, crypto, fedClient, fedLogin, clock, "local", "admin.com")

	tenantUUID := uuid.New()
	flowSessionID := uuid.New()
	providerUUID := uuid.New()

	allowAdminPartition(storage, tenantUUID)
	storage.GetIdentityProviderByAliasMock.Expect(minimock.AnyContext, tenantUUID, model.AdminSSOAliasName).Return(&model.IdentityProvider{
		ID:          providerUUID,
		IDPType:     model.OpenIDConnectIDPType,
		Alias:       model.AdminSSOAliasName,
		Enabled:     true,
		PartitionID: testAdminPartitionID,
		Config: model.IdentityProviderConfig{
			DiscoveryEndpoint:     "https://admin.com/.well-known/openid-configuration",
			ClientID:              "already-provisioned-id", // Bypasses DCR!
			AuthorizationEndpoint: "",                       // Triggers Discovery!
			TokenEndpoint:         "",                       // Triggers Discovery!
		},
	}, nil)

	fedClient.FetchOIDCDiscoveryMetadataMock.Expect(minimock.AnyContext, "https://admin.com/.well-known/openid-configuration").Return(&model.OIDCDiscoveryMetadata{
		Issuer:                "https://admin.com",
		AuthorizationEndpoint: "https://admin.com/oauth/authorize",
		TokenEndpoint:         "https://admin.com/oauth/token",
		JwksURI:               "https://admin.com/.well-known/jwks.json",
	}, nil)

	// ASSERTION: Ensure CreateIdentityProvider is called to persist the discovered metadata back to the DB!
	adminStorage.CreateIdentityProviderMock.Set(func(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) error {
		if provider.Config.AuthorizationEndpoint != "https://admin.com/oauth/authorize" {
			t.Errorf("expected auth endpoint 'https://admin.com/oauth/authorize', got '%s'", provider.Config.AuthorizationEndpoint)
		}
		if provider.Config.TokenEndpoint != "https://admin.com/oauth/token" {
			t.Errorf("expected token endpoint 'https://admin.com/oauth/token', got '%s'", provider.Config.TokenEndpoint)
		}
		if provider.Config.JwksURI != "https://admin.com/.well-known/jwks.json" {
			t.Errorf("expected jwks uri 'https://admin.com/.well-known/jwks.json', got '%s'", provider.Config.JwksURI)
		}
		return nil
	})

	fedLogin.InitiateFederatedLoginMock.Expect(minimock.AnyContext, port.InitiateFederatedLoginCommand{
		TenantID:           tenantUUID,
		IdentityProviderID: providerUUID,
		ClientID:           "admin_ui",
		RequestedScopes:    []string{"openid", "profile", "email"},
		LocalCallbackURI:   "https://callback",
		FinalTargetURI:     "https://final",
		FlowSessionID:      flowSessionID,
	}).Return(&port.InitiateFederatedLoginResponse{
		TargetRedirectURL: "https://admin.com/oauth/authorize?client_id=already-provisioned-id",
	}, nil)

	resp, err := svc.InitiateAdminLogon(context.Background(), tenantUUID, flowSessionID, "https://callback", "https://final")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.TargetRedirectURL != "https://admin.com/oauth/authorize?client_id=already-provisioned-id" {
		t.Errorf("expected redirect URL 'https://admin.com/oauth/authorize?client_id=already-provisioned-id', got '%s'", resp.TargetRedirectURL)
	}
}

// testAdminPartitionID is the id the tests give the administrative partition of a tenant.
const testAdminPartitionID = int64(18)

func allowAdminPartition(storage *portmock.StorageMock, tenantID uuid.UUID) {
	storage.GetPartitionByAliasMock.Optional().Set(func(ctx context.Context, id uuid.UUID, alias string) (*model.Partition, error) {
		if id != tenantID || alias != model.AdminPartitionAliasName {
			return nil, port.ErrPartitionNotFound
		}
		return &model.Partition{ID: testAdminPartitionID, TenantID: id, AliasName: alias}, nil
	})
}

// The console signs in to the fixed administrative partition. A provider anywhere else would let the sign-in
// complete and then fail the guard of the console, so it is refused before anything starts.
func TestAdminLogonService_InitiateAdminLogon_RefusesAProviderOutsideTheAdministrativePartition(t *testing.T) {
	for name, partitionID := range map[string]int64{"another partition": testAdminPartitionID + 1, "no partition": 0} {
		t.Run(name, func(t *testing.T) {
			ctrl := minimock.NewController(t)
			storage := portmock.NewStorageMock(ctrl)
			allowTenant(storage)
			fedLogin := portmock.NewFederatedLoginUseCaseMock(ctrl) // strict: no federated login may start
			svc := NewAdminLogonService(storage, nil, nil, nil, nil, fedLogin, portmock.NewMockClock(time.Now()), "local", "admin.com")
			tenantUUID := uuid.New()
			allowAdminPartition(storage, tenantUUID)
			storage.GetIdentityProviderByAliasMock.Return(&model.IdentityProvider{
				ID: uuid.New(), IDPType: model.OpenIDConnectIDPType, Alias: model.AdminSSOAliasName, Enabled: true, PartitionID: partitionID,
				Config: model.IdentityProviderConfig{ClientID: "admin_ui", AuthorizationEndpoint: "https://auth", TokenEndpoint: "https://token"}, Issuer: "https://admin.com",
			}, nil)

			_, err := svc.InitiateAdminLogon(context.Background(), tenantUUID, uuid.New(), "https://callback", "https://final")

			require.ErrorIs(t, err, port.ErrInvalidRequest)
			assert.Contains(t, err.Error(), model.AdminPartitionAliasName)
		})
	}
}

func TestAdminLogonService_InitiateAdminLogon_RefusesATenantWithoutAnAdministrativePartition(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	svc := NewAdminLogonService(storage, nil, nil, nil, nil, portmock.NewFederatedLoginUseCaseMock(ctrl), portmock.NewMockClock(time.Now()), "local", "admin.com")
	tenantUUID := uuid.New()
	storage.GetPartitionByAliasMock.Return(nil, port.ErrPartitionNotFound)
	storage.GetIdentityProviderByAliasMock.Return(&model.IdentityProvider{ID: uuid.New(), IDPType: model.OpenIDConnectIDPType, Alias: model.AdminSSOAliasName, Enabled: true}, nil)

	_, err := svc.InitiateAdminLogon(context.Background(), tenantUUID, uuid.New(), "https://callback", "https://final")

	require.ErrorIs(t, err, port.ErrPartitionNotFound)
}

// ---- finding the provider the console signs in through ----

func newAdminSSOLookupFixture(t *testing.T) (*AdminLogonService, *portmock.StorageMock, uuid.UUID) {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	// strict federated login: nothing may start for a provider that fails a check
	svc := NewAdminLogonService(storage, nil, nil, nil, nil, portmock.NewFederatedLoginUseCaseMock(ctrl), portmock.NewMockClock(time.Now()), "local", "admin.com")
	tenantID := uuid.New()
	allowAdminPartition(storage, tenantID)
	return svc, storage, tenantID
}

func TestAdminLogonService_InitiateAdminLogon_FindsTheProviderByItsAlias(t *testing.T) {
	svc, storage, tenantID := newAdminSSOLookupFixture(t)
	storage.GetIdentityProviderByAliasMock.Expect(minimock.AnyContext, tenantID, "admin-sso").Return(nil, port.ErrIdentityProviderNotFound)

	_, err := svc.InitiateAdminLogon(context.Background(), tenantID, uuid.New(), "https://callback", "https://final")

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
	assert.Equal(t, "admin-sso", model.AdminSSOAliasName, "the alias the console and the tenant bootstrap agree on")
}

func TestAdminLogonService_InitiateAdminLogon_RefusesAProviderThatIsNotOIDC(t *testing.T) {
	svc, storage, tenantID := newAdminSSOLookupFixture(t)
	storage.GetIdentityProviderByAliasMock.Return(&model.IdentityProvider{ID: uuid.New(), IDPType: model.UsernamePasswordIDPType, Alias: model.AdminSSOAliasName, Enabled: true, PartitionID: testAdminPartitionID}, nil)

	_, err := svc.InitiateAdminLogon(context.Background(), tenantID, uuid.New(), "https://callback", "https://final")

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

func TestAdminLogonService_InitiateAdminLogon_RefusesADisabledProvider(t *testing.T) {
	svc, storage, tenantID := newAdminSSOLookupFixture(t)
	storage.GetIdentityProviderByAliasMock.Return(&model.IdentityProvider{ID: uuid.New(), IDPType: model.OpenIDConnectIDPType, Alias: model.AdminSSOAliasName, Enabled: false, PartitionID: testAdminPartitionID}, nil)

	_, err := svc.InitiateAdminLogon(context.Background(), tenantID, uuid.New(), "https://callback", "https://final")

	require.ErrorIs(t, err, port.ErrIdentityProviderDisabled, "an administrator who disabled the provider switched console sign-in off")
}

func TestAdminLogonService_InitiateAdminLogon_ALookupThatReturnsNothingIsRefused(t *testing.T) {
	svc, storage, tenantID := newAdminSSOLookupFixture(t)
	storage.GetIdentityProviderByAliasMock.Return(nil, nil) // a misbehaving adapter must not cause a nil dereference

	_, err := svc.InitiateAdminLogon(context.Background(), tenantID, uuid.New(), "https://callback", "https://final")

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

// ---- signing out of the identity provider the console signed in through ----

func newLogoutLookupFixture(t *testing.T) (*AdminLogonService, *portmock.StorageMock, port.AdminLogoutCommand, *model.FederatedSession) {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl) // no tenant gate expected: signing out only reduces access
	svc := NewAdminLogonService(storage, nil, nil, nil, nil, portmock.NewFederatedLoginUseCaseMock(ctrl), portmock.NewMockClock(time.Now()), "local", "admin.com")
	cmd := port.AdminLogoutCommand{TenantID: uuid.New(), PartitionID: testAdminPartitionID, SessionID: uuid.New(), PostLogoutURI: "https://tenant.example.com/admin"}
	federated := &model.FederatedSession{TenantUUID: cmd.TenantID, PartitionID: cmd.PartitionID, SessionID: cmd.SessionID.String(), IdentityProviderID: uuid.New(), UpstreamIDToken: "id-token-123"}
	storage.GetFederatedSessionByLocalSessionIDMock.Expect(minimock.AnyContext, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String()).Return(federated, nil)
	return svc, storage, cmd, federated
}

func adminSSOWith(id uuid.UUID, mutate func(*model.IdentityProvider)) *model.IdentityProvider {
	p := &model.IdentityProvider{
		ID: id, IDPType: model.OpenIDConnectIDPType, Alias: model.AdminSSOAliasName, Enabled: true, PartitionID: testAdminPartitionID,
		Config: model.IdentityProviderConfig{SLOEnabled: true, EndSessionEndpoint: "https://admin.com/oauth/logout"},
	}
	if mutate != nil {
		mutate(p)
	}
	return p
}

func TestAdminLogonService_InitiateAdminLogout_BuildsTheEndSessionURLAndForgetsTheTokens(t *testing.T) {
	svc, storage, cmd, federated := newLogoutLookupFixture(t)
	storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, nil), nil)
	storage.DeleteFederatedSessionMock.Expect(minimock.AnyContext, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String()).Return(nil)

	target, err := svc.InitiateAdminLogout(context.Background(), cmd)

	require.NoError(t, err)
	parsed, err := url.Parse(target)
	require.NoError(t, err)
	assert.Equal(t, "https://admin.com/oauth/logout", parsed.Scheme+"://"+parsed.Host+parsed.Path)
	assert.Equal(t, "id-token-123", parsed.Query().Get("id_token_hint"))
	assert.Equal(t, "https://tenant.example.com/admin", parsed.Query().Get("post_logout_redirect_uri"))
}

func TestAdminLogonService_InitiateAdminLogout_KeepsTheQueryOfTheEndpointAndEscapesTheValues(t *testing.T) {
	svc, storage, cmd, federated := newLogoutLookupFixture(t)
	storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, func(p *model.IdentityProvider) {
		p.Config.EndSessionEndpoint = "https://admin.com/oauth/logout?tenant=a"
	}), nil)
	storage.DeleteFederatedSessionMock.Return(nil)
	cmd.PostLogoutURI = "https://tenant.example.com/admin?x=1&y=2"

	target, err := svc.InitiateAdminLogout(context.Background(), cmd)

	require.NoError(t, err)
	parsed, _ := url.Parse(target)
	assert.Equal(t, "a", parsed.Query().Get("tenant"))
	assert.Equal(t, "https://tenant.example.com/admin?x=1&y=2", parsed.Query().Get("post_logout_redirect_uri"), "survives as one value")
}

func TestAdminLogonService_InitiateAdminLogout_NothingToEndWithoutSingleLogout(t *testing.T) {
	for name, mutate := range map[string]func(*model.IdentityProvider){
		"single logout is off":    func(p *model.IdentityProvider) { p.Config.SLOEnabled = false },
		"no end-session endpoint": func(p *model.IdentityProvider) { p.Config.EndSessionEndpoint = "" },
	} {
		t.Run(name, func(t *testing.T) {
			svc, storage, cmd, federated := newLogoutLookupFixture(t)
			storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, mutate), nil)
			storage.DeleteFederatedSessionMock.Expect(minimock.AnyContext, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String()).Return(nil)

			target, err := svc.InitiateAdminLogout(context.Background(), cmd)

			require.NoError(t, err)
			assert.Empty(t, target, "the console just ends its own session")
		})
	}
}

func TestAdminLogonService_InitiateAdminLogout_NoStoredTokenMeansNoDetour(t *testing.T) {
	svc, storage, cmd, federated := newLogoutLookupFixture(t)
	federated.UpstreamIDToken = ""
	storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, nil), nil)
	storage.DeleteFederatedSessionMock.Return(nil)

	target, err := svc.InitiateAdminLogout(context.Background(), cmd)

	require.NoError(t, err)
	assert.Empty(t, target, "without the token the provider cannot tell which session to end")
}

func TestAdminLogonService_InitiateAdminLogout_ASessionWithoutUpstreamTokensIsNotAnError(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	svc := NewAdminLogonService(storage, nil, nil, nil, nil, nil, portmock.NewMockClock(time.Now()), "local", "admin.com")
	storage.GetFederatedSessionByLocalSessionIDMock.Return(nil, port.ErrSessionNotFound)

	target, err := svc.InitiateAdminLogout(context.Background(), port.AdminLogoutCommand{TenantID: uuid.New(), SessionID: uuid.New()})

	require.NoError(t, err)
	assert.Empty(t, target)
}

func TestAdminLogonService_InitiateAdminLogout_AStorageFailureIsReported(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	svc := NewAdminLogonService(storage, nil, nil, nil, nil, nil, portmock.NewMockClock(time.Now()), "local", "admin.com")
	storage.GetFederatedSessionByLocalSessionIDMock.Return(nil, errors.New("db down"))

	_, err := svc.InitiateAdminLogout(context.Background(), port.AdminLogoutCommand{TenantID: uuid.New(), SessionID: uuid.New()})

	require.Error(t, err)
}

func TestAdminLogonService_InitiateAdminLogout_AnUnusableEndpointIsRefusedButTheTokensAreStillForgotten(t *testing.T) {
	for name, endpoint := range map[string]string{"javascript scheme": "javascript:alert(1)", "no host": "https:///logout", "not a url": "://"} {
		t.Run(name, func(t *testing.T) {
			svc, storage, cmd, federated := newLogoutLookupFixture(t)
			storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, func(p *model.IdentityProvider) { p.Config.EndSessionEndpoint = endpoint }), nil)
			storage.DeleteFederatedSessionMock.Expect(minimock.AnyContext, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String()).Return(nil)

			target, err := svc.InitiateAdminLogout(context.Background(), cmd)

			require.ErrorIs(t, err, port.ErrInvalidRequest)
			assert.Empty(t, target)
		})
	}
}

func TestAdminLogonService_InitiateAdminLogout_AnUnloadableProviderIsReportedAndTheTokensAreForgotten(t *testing.T) {
	svc, storage, cmd, _ := newLogoutLookupFixture(t)
	storage.GetIdentityProviderByUUIDMock.Return(nil, port.ErrIdentityProviderNotFound)
	storage.DeleteFederatedSessionMock.Return(nil)

	_, err := svc.InitiateAdminLogout(context.Background(), cmd)

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

func TestAdminLogonService_InitiateAdminLogout_AProviderStorageFailureKeepsItsCause(t *testing.T) {
	svc, storage, cmd, _ := newLogoutLookupFixture(t)
	dbDown := errors.New("db down")
	storage.GetIdentityProviderByUUIDMock.Return(nil, dbDown)
	storage.DeleteFederatedSessionMock.Return(nil)

	_, err := svc.InitiateAdminLogout(context.Background(), cmd)

	require.ErrorIs(t, err, dbDown, "an outage must not be reported as a missing provider")
	assert.NotErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

func TestAdminLogonService_InitiateAdminLogout_AMissingProviderIsReportedAndTheTokensAreForgotten(t *testing.T) {
	svc, storage, cmd, _ := newLogoutLookupFixture(t)
	storage.GetIdentityProviderByUUIDMock.Return(nil, nil) // a misbehaving adapter must not cause a nil dereference
	storage.DeleteFederatedSessionMock.Expect(minimock.AnyContext, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String()).Return(nil)

	_, err := svc.InitiateAdminLogout(context.Background(), cmd)

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

func TestAdminLogonService_InitiateAdminLogout_PlainHTTPIsLocalOnly(t *testing.T) {
	for appEnv, wantErr := range map[string]bool{"local": false, "production": true} {
		t.Run(appEnv, func(t *testing.T) {
			svc, storage, cmd, federated := newLogoutLookupFixture(t)
			svc.appEnv = appEnv
			storage.GetIdentityProviderByUUIDMock.Return(adminSSOWith(federated.IdentityProviderID, func(p *model.IdentityProvider) {
				p.Config.EndSessionEndpoint = "http://admin.com/oauth/logout"
			}), nil)
			storage.DeleteFederatedSessionMock.Return(nil)

			target, err := svc.InitiateAdminLogout(context.Background(), cmd)

			if wantErr {
				require.ErrorIs(t, err, port.ErrInvalidRequest, "the ID token would travel in clear text")
				assert.Empty(t, target)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, target, "http://admin.com/oauth/logout?")
		})
	}
}

// The case the e2e world used to hide by provisioning the client: a tenant that has just been created opens its
// console for the first time. The client registers in the group the tenant got when it was created.
func TestConsoleFirstSignIn_RegistersTheClientInTheGroupOfItsOwnTenant(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	s := newConsoleSignIn(t, w)

	require.NoError(t, s.signIn(acme, "https://acme.example.com/oauth/federation/callback"))

	require.NotNil(t, s.signed)
	assert.Equal(t, model.AdminUIProfileName+";"+model.ConsoleGroupName(acme.ID), s.signed.SoftwareID, "the statement names the group of this tenant")
	provider, err := w.storage.GetIdentityProviderByAlias(context.Background(), acme.ID, model.AdminSSOAliasName)
	require.NoError(t, err)
	require.NotEmpty(t, provider.Config.ClientID, "the provider now holds the registered client")
	_, _, group, err := w.storage.GetApplicationByClientID(context.Background(), w.admin.ID, provider.Config.ClientID)
	require.NoError(t, err, "the client lives in the administrative tenant, which is the identity provider")
	assert.Equal(t, model.ConsoleGroupName(acme.ID), group.GroupName)
}

// A console can only register the callback of its own tenant: another tenant's callback is not in its group.
func TestConsoleFirstSignIn_ACallbackOfAnotherTenantIsRefused(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	w.createTenant(t, "globex.example.com")
	s := newConsoleSignIn(t, w)

	err := s.signIn(acme, "https://globex.example.com/oauth/federation/callback")

	require.Error(t, err)
	assert.ErrorContains(t, err, "deviates from group whitelists")
	provider, perr := w.storage.GetIdentityProviderByAlias(context.Background(), acme.ID, model.AdminSSOAliasName)
	require.NoError(t, perr)
	assert.Empty(t, provider.Config.ClientID, "nothing was registered")
}

// Two tenants register separately and end up in separate groups.
func TestConsoleFirstSignIn_EachTenantRegistersInItsOwnGroup(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	globex := w.createTenant(t, "globex.example.com")
	s := newConsoleSignIn(t, w)

	require.NoError(t, s.signIn(acme, "https://acme.example.com/oauth/federation/callback"))
	require.NoError(t, s.signIn(globex, "https://globex.example.com/oauth/federation/callback"))

	ctx := context.Background()
	acmeProvider, err := w.storage.GetIdentityProviderByAlias(ctx, acme.ID, model.AdminSSOAliasName)
	require.NoError(t, err)
	globexProvider, err := w.storage.GetIdentityProviderByAlias(ctx, globex.ID, model.AdminSSOAliasName)
	require.NoError(t, err)
	_, _, acmeGroup, err := w.storage.GetApplicationByClientID(ctx, w.admin.ID, acmeProvider.Config.ClientID)
	require.NoError(t, err)
	_, _, globexGroup, err := w.storage.GetApplicationByClientID(ctx, w.admin.ID, globexProvider.Config.ClientID)
	require.NoError(t, err)
	assert.NotEqual(t, acmeGroup.ID, globexGroup.ID)
}

// If the group is missing (a tenant created before the administrative tenant, or by hand), registration fails loudly
// and says which group is missing, instead of registering into a shared group.
func TestConsoleFirstSignIn_AMissingGroupFailsLoudly(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	require.NoError(t, w.storage.DeleteApplicationGroupWithApplications(context.Background(), w.admin.ID, model.ConsoleGroupName(acme.ID)))
	s := newConsoleSignIn(t, w)

	err := s.signIn(acme, "https://acme.example.com/oauth/federation/callback")

	require.Error(t, err)
	assert.ErrorContains(t, err, model.ConsoleGroupName(acme.ID))
}
