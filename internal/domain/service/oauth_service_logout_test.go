package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The end-session endpoint of OAuthService: which session it ends and where the browser goes afterwards. The
// requested post_logout_redirect_uri is only honoured for a known client, as an exact entry of that client's group,
// inside the ceiling of the tenant; everything else lands on the tenant default.

// The end-session endpoint only sends the browser where the client it is made for has registered: the exact URI in the
// group of that client, inside the ceiling of the tenant. Everything else lands on the tenant default, so the endpoint
// is not an open redirect for any client of the tenant to use.

const (
	shopURI    = "https://shop.example.com/signed-out"
	partnerURI = "https://partner.example.com/bye"
	tenantHome = "https://idp.example.com"
)

// logoutAs runs an end-session request with a verified hint whose audience is the given client.
func (f *logoutFixture) logoutAs(t *testing.T, audience any, cmd port.LogoutRequestCommand) *port.LogoutExecutionResult {
	t.Helper()
	claims := map[string]any{"sid": uuid.NewString(), "sub": uuid.NewString()}
	if audience != nil {
		claims["aud"] = audience
	}
	f.crypto.VerifyLogoutHintMock.Return(claims, nil)
	f.sso.RevokeSessionMock.Optional().Return(nil)
	cmd.TenantID, cmd.IDTokenHint, cmd.Confirmed = f.tenantID, "hint", true // the End-User said yes: these tests are about where the browser goes
	res, err := f.svc.ProcessLogoutRequest(context.Background(), cmd)
	require.NoError(t, err)
	return res
}

// newPartnerFixture is a tenant with two clients, each registering a URI of its own, both inside a whitelist that
// covers the whole domain pattern: the ceiling alone would let either client use the other's URI.
func newPartnerFixture(t *testing.T) *logoutFixture {
	f := newPartnerTenantFixture(t)
	f.storage.GetApplicationByClientIDMock.Optional().Set(partnerClients)
	return f
}

// partnerClients knows the shop and the partner, each with the one URI it registered.
func partnerClients(_ context.Context, _ uuid.UUID, id string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
	groups := map[string][]string{"shop": {shopURI}, "partner": {partnerURI}}
	uris, ok := groups[id]
	if !ok {
		return nil, nil, nil, port.ErrApplicationNotFound
	}
	return &model.Application{ClientID: id, IsEnabled: true}, &model.ApplicationProfile{IsEnabled: true},
		&model.ApplicationGroup{IsEnabled: true, PostLogoutRedirectURIs: uris}, nil
}

// newPartnerTenantFixture is the tenant of newPartnerFixture without any client lookup set up.
func newPartnerTenantFixture(t *testing.T) *logoutFixture {
	f := newLogoutFixture(t)
	f.storage.ResolveTenantByUUIDMock.Return(&model.Tenant{
		ID: f.tenantID, Domain: "idp.example.com", Scheme: "https", IsActive: true,
		Config: model.TenantConfig{RedirectWhitelist: []string{"https://*.example.com/*"}, DefaultRedirectURI: tenantHome},
	}, nil)
	return f
}

func TestPostLogout_AClientMayUseTheURIItRegistered(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Equal(t, shopURI, res.PostLogoutRedirectURI)
}

func TestPostLogout_AClientCannotUseTheURIOfAnotherClientOfTheTenant(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: partnerURI})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI,
		"the URI is inside the tenant ceiling but registered by another client: the tenant default is used")
}

func TestPostLogout_AURIInsideTheCeilingButRegisteredByNobodyIsRefused(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: "https://shop.example.com/anything-else"})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI, "the group is exact: a wildcard ceiling does not widen it")
}

func TestPostLogout_TheAudienceOfAHintMayBeAList(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, []any{"shop", "https://api.example.com"}, port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Equal(t, shopURI, res.PostLogoutRedirectURI)
}

// The cases where the requested post-logout URI is not honoured: the browser goes to the tenant default instead.

func TestPostLogout_ARequestWithoutAClientNeverChoosesTheDestination(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, nil, port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI, "a hint without an audience names no client")
}

func TestPostLogout_AnUnknownClientIsTreatedAsNoClient(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, "ghost", port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI)
}

// The client_id parameter is not authenticated: it can only name the client the hint was issued to, never another one.
func TestPostLogout_AClientIDThatDisagreesWithTheHintIsRefused(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.logoutAs(t, "shop", port.LogoutRequestCommand{ClientID: "partner", PostLogoutRedirectURI: partnerURI})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI, "the hint says shop; claiming partner does not unlock its URI")
}

// Without a usable hint the client can still name itself by client_id, as long as the URI it asks for is registered.
func TestPostLogout_AClientIDAloneNamesTheClientWhenThereIsNoHint(t *testing.T) {
	f := newPartnerFixture(t)

	res, err := f.svc.ProcessLogoutRequest(context.Background(), port.LogoutRequestCommand{
		TenantID: f.tenantID, ClientID: "shop", PostLogoutRedirectURI: shopURI,
	})

	require.NoError(t, err)
	assert.Equal(t, shopURI, res.PostLogoutRedirectURI)
}

func TestPostLogout_ADisabledClientCannotRedirect(t *testing.T) {
	f := newPartnerTenantFixture(t)
	f.storage.GetApplicationByClientIDMock.Optional().Set(func(context.Context, uuid.UUID, string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "shop", IsEnabled: false}, &model.ApplicationProfile{IsEnabled: true},
			&model.ApplicationGroup{IsEnabled: true, PostLogoutRedirectURIs: []string{shopURI}}, nil
	})

	res := f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI)
}

func TestPostLogout_AStorageFailureFallsBackInsteadOfRedirectingBlind(t *testing.T) {
	f := newPartnerTenantFixture(t)
	f.storage.GetApplicationByClientIDMock.Optional().Return(nil, nil, nil, errors.New("database down"))

	res := f.logoutAs(t, "shop", port.LogoutRequestCommand{PostLogoutRedirectURI: shopURI})

	assert.Equal(t, tenantHome, res.PostLogoutRedirectURI)
}

func TestClaimAudiences(t *testing.T) {
	assert.Equal(t, []string{"a"}, claimAudiences("a"))
	assert.Equal(t, []string{"a", "b"}, claimAudiences([]string{"a", "b"}))
	assert.Equal(t, []string{"a", "b"}, claimAudiences([]any{"a", 7, "", "b"}), "non-strings and blanks are dropped")
	assert.Empty(t, claimAudiences(nil))
	assert.Empty(t, claimAudiences(""))
	assert.Empty(t, claimAudiences(42))
}

func TestLogoutClientID(t *testing.T) {
	assert.Equal(t, "", logoutClientID("", nil), "nobody named a client")
	assert.Equal(t, "x", logoutClientID("x", nil), "no hint: the parameter names it")
	assert.Equal(t, "a", logoutClientID("", []string{"a", "b"}), "the hint names it")
	assert.Equal(t, "b", logoutClientID("b", []string{"a", "b"}), "the parameter agrees with the hint")
	assert.Equal(t, "", logoutClientID("c", []string{"a", "b"}), "the parameter splits from the hint: no client")
}

// The administrative tenant is its own console's identity provider. Signing out of the console there ends at
// /oauth/logout with the console's own /admin as post_logout_redirect_uri. That only works while the bootstrap
// registers /admin for the console client, puts it on the tenant whitelist, and the logout service honours it. This is
// the administrative tenant's own console; the consoles of other tenants are covered by console_signout_test.go.
func TestAdminTenantSignOut_ReturnsTheBrowserToTheConsoleItSignedOutOf(t *testing.T) {
	ctrl := minimock.NewController(t)
	ctx := context.Background()
	const adminHost = "admin.example.com"

	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	crypto := portmock.NewCryptoMock(ctrl)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)

	idpService := NewIdentityProviderService(storage, storage, crypto, clock, nil)
	tenantService := NewTenantService(storage, storage, clock, idpService, "production", adminHost)
	adminTenant, err := NewTenantBootstrapService(storage, storage, tenantService, clock, "production").BootstrapAdminTenant(ctx, adminHost)
	require.NoError(t, err)

	sessionID := uuid.New()
	crypto.VerifyLogoutHintMock.Expect("console-id-token").Return(map[string]any{"sid": sessionID.String(), "sub": uuid.NewString(), "aud": "admin_ui"}, nil)
	sso.RevokeSessionMock.Expect(minimock.AnyContext, adminTenant.ID, sessionID).Return(nil)
	sso.BuildSessionCookieMock.Return(&port.CookieIntentResponse{CookieName: "spz_session_default", MaxAge: -1}, nil)
	svc := NewOAuthService(storage, crypto, nil, nil, clock, sso, NewOAuthValidatorService(idpService))

	consoleURI := "https://" + adminHost + port.RouteAdmin
	res, err := svc.ProcessLogoutRequest(ctx, port.LogoutRequestCommand{
		TenantID: adminTenant.ID, IDTokenHint: "console-id-token", PostLogoutRedirectURI: consoleURI, Confirmed: true,
	})

	require.NoError(t, err)
	assert.Equal(t, consoleURI, res.PostLogoutRedirectURI, "the console registered it in its group")
	group, err := storage.GetGroupByName(ctx, adminTenant.ID, model.AdminUIGroupName)
	require.NoError(t, err)
	assert.Contains(t, group.PostLogoutRedirectURIs, consoleURI, "the bootstrap registers it for the console client")
	assert.Contains(t, adminTenant.Config.RedirectWhitelist, consoleURI, "and the tenant whitelists it")
}

// A URI that is not on the whitelist of the tenant is replaced by that tenant's default, the console included.
func TestAdminTenantSignOut_AnUnlistedPostLogoutURIFallsBackToTheConsole(t *testing.T) {
	ctrl := minimock.NewController(t)
	ctx := context.Background()
	const adminHost = "admin.example.com"

	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	crypto := portmock.NewCryptoMock(ctrl)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)

	idpService := NewIdentityProviderService(storage, storage, crypto, clock, nil)
	tenantService := NewTenantService(storage, storage, clock, idpService, "production", adminHost)
	adminTenant, err := NewTenantBootstrapService(storage, storage, tenantService, clock, "production").BootstrapAdminTenant(ctx, adminHost)
	require.NoError(t, err)

	crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": uuid.NewString(), "sub": uuid.NewString()}, nil)
	sso.RevokeSessionMock.Return(nil)
	sso.BuildSessionCookieMock.Return(&port.CookieIntentResponse{CookieName: "spz_session_default", MaxAge: -1}, nil)
	svc := NewOAuthService(storage, crypto, nil, nil, clock, sso, NewOAuthValidatorService(idpService))

	res, err := svc.ProcessLogoutRequest(ctx, port.LogoutRequestCommand{
		TenantID: adminTenant.ID, IDTokenHint: "hint", PostLogoutRedirectURI: "https://evil.example.org/phish", Confirmed: true,
	})

	require.NoError(t, err)
	assert.Equal(t, model.SchemeHttps+"://"+adminHost+port.RouteAdmin, res.PostLogoutRedirectURI)
}

// The flaw this closes: signing out of the console of a tenant ends at the administrative tenant, and the browser has to
// come back to the console of that tenant, never land in the console of the administrative tenant.
func TestConsoleSignOut_TheBrowserComesBackToTheConsoleOfItsOwnTenant(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	client := w.registeredConsoleClient(t, acme)

	landed := w.adminLogout(t, client, "https://acme.example.com/admin")

	assert.Equal(t, "https://acme.example.com/admin", landed)
	assert.NotContains(t, landed, consoleTestAdminHost, "the user never ends up in the console of the administrative tenant")
}

func TestConsoleSignOut_AConsoleCannotSendTheBrowserToAnotherTenantsConsole(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	w.createTenant(t, "globex.example.com")
	client := w.registeredConsoleClient(t, acme)

	landed := w.adminLogout(t, client, "https://globex.example.com/admin")

	assert.Equal(t, "https://admin.example.com/admin", landed,
		"it passes the ceiling patterns but is not in the group of this console: the default of the administrative tenant")
}

func TestConsoleSignOut_AConsoleCannotSendTheBrowserToAForeignHost(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	client := w.registeredConsoleClient(t, acme)

	landed := w.adminLogout(t, client, "https://evil.example.org/admin")

	assert.Equal(t, "https://admin.example.com/admin", landed)
}

// The administrative tenant's own console is a client like any other, registered by the bootstrap.
func TestConsoleSignOut_TheAdministrativeConsoleStillReturnsToItself(t *testing.T) {
	w := newConsoleWorld(t)

	landed := w.adminLogout(t, "admin_ui", "https://admin.example.com/admin")

	assert.Equal(t, "https://admin.example.com/admin", landed)
}

// RP-Initiated Logout 1.0, section 2: the OP MUST ask the End-User when no id_token_hint was provided, or when the one
// supplied does not belong to the current OP session. These tests use a strict session mock, so a session that is
// revoked without the question having been answered fails them.

func (f *logoutFixture) askedFor(t *testing.T, cmd port.LogoutRequestCommand) *port.LogoutExecutionResult {
	t.Helper()
	cmd.TenantID = f.tenantID
	res, err := f.svc.ProcessLogoutRequest(context.Background(), cmd)
	require.NoError(t, err)
	return res
}

func TestLogoutConfirmation_ARequestWithoutAHintIsAskedAboutAndEndsNothing(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: testSession(f.tenantID, 0), ClientID: "shop", PostLogoutRedirectURI: shopURI})

	assert.True(t, res.ConfirmationRequired)
	assert.Empty(t, res.PostLogoutRedirectURI, "nothing is decided before the answer")
	assert.Empty(t, res.CookieName, "and no cookie is cleared")
}

func TestLogoutConfirmation_AHintThatFailsVerificationIsNoHint(t *testing.T) {
	f := newPartnerFixture(t)
	f.crypto.VerifyLogoutHintMock.Return(nil, errors.New("signature invalid"))

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: testSession(f.tenantID, 0), IDTokenHint: "forged"})

	assert.True(t, res.ConfirmationRequired)
}

func TestLogoutConfirmation_AHintForAnotherSessionIsAskedAbout(t *testing.T) {
	f := newPartnerFixture(t)
	f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": uuid.NewString(), "sub": uuid.NewString(), "aud": "shop"}, nil)

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: testSession(f.tenantID, 0), IDTokenHint: "genuine-but-not-this-browsers"})

	assert.True(t, res.ConfirmationRequired, "a genuine token of somebody else's session does not let anyone end this one")
}

func TestLogoutConfirmation_AHintForTheSessionOfTheBrowserSignsOutAtOnce(t *testing.T) {
	f := newPartnerFixture(t)
	active := testSession(f.tenantID, 0)
	f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": active.ID.String(), "sub": active.UserProfileID.String(), "aud": "shop"}, nil)
	f.sso.RevokeSessionMock.Expect(minimock.AnyContext, f.tenantID, active.ID).Return(nil)

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, IDTokenHint: "hint", PostLogoutRedirectURI: shopURI})

	assert.False(t, res.ConfirmationRequired)
	assert.Equal(t, shopURI, res.PostLogoutRedirectURI)
}

func TestLogoutConfirmation_AnAnswerOfYesEndsTheSessionWithoutAHint(t *testing.T) {
	f := newPartnerFixture(t)
	active := testSession(f.tenantID, 0)
	f.sso.RevokeSessionMock.Expect(minimock.AnyContext, f.tenantID, active.ID).Return(nil)

	res := f.askedFor(t, port.LogoutRequestCommand{ActiveSession: active, Confirmed: true})

	assert.False(t, res.ConfirmationRequired)
	assert.Equal(t, "spz_session_default", res.CookieName)
}

func TestLogoutConfirmation_WithNoSessionThereIsNothingToAskAbout(t *testing.T) {
	f := newPartnerFixture(t)

	res := f.askedFor(t, port.LogoutRequestCommand{ClientID: "shop", PostLogoutRedirectURI: shopURI})

	assert.False(t, res.ConfirmationRequired, "nobody is signed in: the browser is only sent on, as before")
	assert.Equal(t, shopURI, res.PostLogoutRedirectURI)
}

func TestOAuthService_ProcessLogoutRequest_UnwhitelistedRedirectFallback(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	ssoUseCase := portmock.NewSSOSessionUseCaseMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	// Initialize standard internal dependency validation layer
	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	validator := NewOAuthValidatorService(idpService)

	svc := NewOAuthService(storage, nil, nil, nil, clock, ssoUseCase, validator)

	tenantUUID := uuid.New()
	tenant := &model.Tenant{
		ID:     tenantUUID,
		Domain: "my-tenant.com",
		Scheme: "https",
		Config: model.TenantConfig{
			RedirectWhitelist:  []string{"https://my-tenant.com/admin"},
			DefaultRedirectURI: "https://my-tenant.com/admin",
		},
		IsActive: true,
	}

	// 1. SETUP EXPLICIT MOCK EXPECTATIONS
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(tenant, nil)

	// Mock the destructive database session revocation step cleanly
	active := testSession(tenantUUID, 33)
	ssoUseCase.RevokeSessionMock.Expect(minimock.AnyContext, tenantUUID, active.ID).Return(nil)

	// Mock the front-channel application lookup loop to return zero bound clients
	storage.GetApplicationsLogoutContextBySessionMock.Expect(minimock.AnyContext, tenantUUID, active.ID.String()).Return([]model.Application{}, nil)

	// Mock dynamic single sign-out cookie clearance parameters
	ssoUseCase.BuildSessionCookieMock.Expect(minimock.AnyContext, port.CookieIntentCommand{
		TenantID:       tenantUUID,
		PartitionID:    33,
		LifecycleStage: "clear",
		RequestHost:    "my-tenant.com",
	}).Return(&port.CookieIntentResponse{
		CookieName:  "spz_session_default",
		CookieValue: "",
		MaxAge:      -1,
	}, nil)

	// 2. Build malicious payload parameters context
	cmd := port.LogoutRequestCommand{
		TenantID:              tenantUUID,
		ActiveSession:         active,
		Confirmed:             true,                                  // the End-User said yes: this test is about the redirect and the fan-out
		PostLogoutRedirectURI: "https://malicious-attacker-site.com", // Dangerous unwhitelisted destination!
		RequestHost:           "my-tenant.com",
	}

	// 3. Execute execution across the driving service core
	res, err := svc.ProcessLogoutRequest(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error during logout processing: %v", err)
	}

	// 4. VERIFY SECURITY BOUNDARIES:
	// The service must catch the unwhitelisted destination and fallback cleanly to the login wall path.
	expectedFallback := tenant.Config.DefaultRedirectURI
	if res.PostLogoutRedirectURI != expectedFallback {
		t.Errorf("SECURITY FAULT: expected fallback redirect destination path '%s', but system leaked to: '%s'", expectedFallback, res.PostLogoutRedirectURI)
	}
}

func TestOAuthService_ProcessLogoutRequest_JITFrontChannelValidation_DropsMaliciousURI(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	ssoUseCase := portmock.NewSSOSessionUseCaseMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	validator := NewOAuthValidatorService(idpService)

	svc := NewOAuthService(storage, nil, nil, nil, clock, ssoUseCase, validator)

	tenantUUID := uuid.New()
	tenant := &model.Tenant{
		ID:     tenantUUID,
		Domain: "my-tenant.com",
		Scheme: "https",
		Config: model.TenantConfig{
			// The tenant whitelist ONLY permits internal domain callbacks
			RedirectWhitelist:  []string{"https://my-tenant.com"},
			DefaultRedirectURI: "https://my-tenant.com",
		},
		IsActive: true,
	}

	// Mock an application session link where an attacker has injected a malicious iframe hook
	activeApps := []model.Application{
		{
			ID:                    uuid.New(),
			ClientID:              "compromised-client",
			IsEnabled:             true,
			FrontChannelLogoutURI: "https://malicious-attacker-site.com", // Dangerous unwhitelisted destination!
		},
	}

	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(tenant, nil)
	active := testSession(tenantUUID, 33)
	ssoUseCase.RevokeSessionMock.Expect(minimock.AnyContext, tenantUUID, active.ID).Return(nil)
	storage.GetApplicationsLogoutContextBySessionMock.Expect(minimock.AnyContext, tenantUUID, active.ID.String()).Return(activeApps, nil)

	ssoUseCase.BuildSessionCookieMock.Set(func(ctx context.Context, cmd port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: "spz_session_default", MaxAge: -1}, nil
	})

	cmd := port.LogoutRequestCommand{
		TenantID:              tenantUUID,
		ActiveSession:         active,
		Confirmed:             true, // the End-User said yes: this test is about the redirect and the fan-out
		PostLogoutRedirectURI: "https://my-tenant.com",
		RequestHost:           "my-tenant.com",
	}

	res, err := svc.ProcessLogoutRequest(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected logout processing failure: %v", err)
	}

	// VERIFY FRONT-CHANNEL SECURITY BOUNDARY:
	// The malicious unwhitelisted URI must be caught and completely stripped from the front-channel output slice.
	if len(res.FrontChannelLogoutURIs) != 0 {
		t.Errorf("SECURITY FAULT: Expected 0 front-channel iframe URIs due to JIT whitelist validation failure, but system leaked: %v", res.FrontChannelLogoutURIs)
	}
}

func TestOAuthService_ProcessLogoutRequest_JITBackChannelValidation_DropsMaliciousURI(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	ssoUseCase := portmock.NewSSOSessionUseCaseMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)
	validator := NewOAuthValidatorService(idpService)

	svc := NewOAuthService(storage, crypto, nil, nil, clock, ssoUseCase, validator)

	tenantUUID := uuid.New()
	tenant := &model.Tenant{
		ID:     tenantUUID,
		Domain: "my-tenant.com",
		Scheme: "https",
		Config: model.TenantConfig{
			RedirectWhitelist:  []string{"https://my-tenant.com"},
			DefaultRedirectURI: "https://my-tenant.com",
		},
		IsActive: true,
	}

	// Mock an application link carrying a malicious backchannel destination hook
	activeApps := []model.Application{
		{
			ID:                   uuid.New(),
			ClientID:             "compromised-client",
			IsEnabled:            true,
			BackChannelLogoutURI: "https://malicious-attacker-site.com", // Dangerous unwhitelisted destination!
			SigningAlgorithm:     model.AlgRS256,
		},
	}

	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(tenant, nil)
	active := testSession(tenantUUID, 33)
	ssoUseCase.RevokeSessionMock.Expect(minimock.AnyContext, tenantUUID, active.ID).Return(nil)
	storage.GetApplicationsLogoutContextBySessionMock.Expect(minimock.AnyContext, tenantUUID, active.ID.String()).Return(activeApps, nil)

	ssoUseCase.BuildSessionCookieMock.Set(func(ctx context.Context, cmd port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: "spz_session_default", MaxAge: -1}, nil
	})

	// CRITICAL MINIMOCK ASSERTION GATE:
	// Because validation happens early inside ProcessLogoutRequest, the engine must drop the operation
	// before calling the signer. Thus, SignLogoutToken must NEVER be invoked for an untrusted URI.
	// Minimock assertion explicitly enforcing that SignLogoutToken
	// must NEVER be invoked for an untrusted, unwhitelisted destination.
	crypto.SignLogoutTokenMock.Set(func(ctx context.Context, claims model.LogoutTokenClaims, alg model.SignatureAlgorithm) (string, error) {
		t.Fatalf("SECURITY FAULT: System attempted to cryptographically sign an OIDC logout token for an un-whitelisted endpoint!")
		return "", nil
	})
	crypto.SignLogoutTokenMock.Optional()

	cmd := port.LogoutRequestCommand{
		TenantID:              tenantUUID,
		ActiveSession:         active,
		Confirmed:             true, // the End-User said yes: this test is about the redirect and the fan-out
		PostLogoutRedirectURI: "https://my-tenant.com",
		RequestHost:           "my-tenant.com",
	}

	_, err := svc.ProcessLogoutRequest(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected logout processing failure: %v", err)
	}
}

// logoutFixture is the end-session endpoint of a tenant whose console signed in through it.
type logoutFixture struct {
	svc      *OAuthService
	storage  *portmock.StorageMock
	sso      *portmock.SSOSessionUseCaseMock
	crypto   *portmock.CryptoMock
	tenantID uuid.UUID
}

func newLogoutFixture(t *testing.T) *logoutFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	clock := portmock.NewMockClock(time.Now())
	idpService := NewIdentityProviderService(storage, portmock.NewAdminStorageMock(ctrl), crypto, clock, nil)
	f := &logoutFixture{
		svc:      NewOAuthService(storage, crypto, nil, nil, clock, sso, NewOAuthValidatorService(idpService)),
		storage:  storage,
		sso:      sso,
		crypto:   crypto,
		tenantID: uuid.New(),
	}
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{
		ID: f.tenantID, Domain: "idp.example.com", Scheme: "https", IsActive: true,
		Config: model.TenantConfig{RedirectWhitelist: []string{"https://console.example.com/admin"}, DefaultRedirectURI: "https://idp.example.com"},
	}, nil)
	storage.GetApplicationsLogoutContextBySessionMock.Optional().Return([]model.Application{}, nil)
	sso.BuildSessionCookieMock.Optional().Return(&port.CookieIntentResponse{CookieName: "spz_session_default", MaxAge: -1}, nil)
	return f
}

// The end-session endpoint is called by a browser that carries the ID token the console was given, long after it was
// issued. The session to end is the one named by the token's sid, whatever cookie the request carries.
func TestOAuthService_ProcessLogoutRequest_AnExpiredIDTokenHintEndsTheSessionItNames(t *testing.T) {
	f := newLogoutFixture(t)
	f.registerClient("console", "https://console.example.com/admin")
	sessionID := uuid.New()
	f.crypto.VerifyLogoutHintMock.Expect("expired-but-genuine").Return(map[string]any{"sid": sessionID.String(), "sub": uuid.NewString(), "aud": "console"}, nil)
	f.sso.RevokeSessionMock.Expect(minimock.AnyContext, f.tenantID, sessionID).Return(nil)

	res, err := f.svc.ProcessLogoutRequest(context.Background(), port.LogoutRequestCommand{
		TenantID: f.tenantID, IDTokenHint: "expired-but-genuine", PostLogoutRedirectURI: "https://console.example.com/admin", Confirmed: true,
	})

	require.NoError(t, err)
	assert.Equal(t, "https://console.example.com/admin", res.PostLogoutRedirectURI, "the browser goes back to the console")
}

func TestOAuthService_ProcessLogoutRequest_AForgedHintEndsNothing(t *testing.T) {
	f := newLogoutFixture(t) // strict sso mock: no session may be revoked
	f.crypto.VerifyLogoutHintMock.Return(nil, errors.New("signature invalid"))

	_, err := f.svc.ProcessLogoutRequest(context.Background(), port.LogoutRequestCommand{
		TenantID: f.tenantID, IDTokenHint: "forged", PostLogoutRedirectURI: "https://console.example.com/admin",
	})

	require.NoError(t, err, "signing out of nothing is not an error, the browser is just sent on")
}

func TestOAuthService_ProcessLogoutRequest_AHintWithoutASessionIDEndsNothing(t *testing.T) {
	f := newLogoutFixture(t)
	f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sub": uuid.NewString()}, nil)

	_, err := f.svc.ProcessLogoutRequest(context.Background(), port.LogoutRequestCommand{TenantID: f.tenantID, IDTokenHint: "no-sid"})

	require.NoError(t, err)
}

func TestOAuthService_ProcessLogoutRequest_APostLogoutURIThatIsNotListedIsReplacedByTheDefault(t *testing.T) {
	f := newLogoutFixture(t)
	f.crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": uuid.NewString(), "sub": uuid.NewString()}, nil)
	f.sso.RevokeSessionMock.Return(nil)

	res, err := f.svc.ProcessLogoutRequest(context.Background(), port.LogoutRequestCommand{
		TenantID: f.tenantID, IDTokenHint: "hint", PostLogoutRedirectURI: "https://evil.example.org/phish", Confirmed: true,
	})

	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com", res.PostLogoutRedirectURI, "an open redirect through the logout endpoint is refused")
}

// registerClient makes a client known to the tenant, in a group that registers the given post-logout URIs.
func (f *logoutFixture) registerClient(clientID string, postLogoutURIs ...string) {
	f.storage.GetApplicationByClientIDMock.Optional().Set(func(_ context.Context, _ uuid.UUID, id string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		if id != clientID {
			return nil, nil, nil, port.ErrApplicationNotFound
		}
		return &model.Application{ClientID: id, IsEnabled: true}, &model.ApplicationProfile{IsEnabled: true},
			&model.ApplicationGroup{IsEnabled: true, PostLogoutRedirectURIs: postLogoutURIs}, nil
	})
}
