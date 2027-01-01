package http

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildLocalAdminTestAdapter(ctrl *minimock.Controller) (*HttpAdapter, *portmock.AdminLogonUseCaseMock, *portmock.TenantUseCaseMock, *portmock.StorageMock, *portmock.SSOSessionUseCaseMock) {
	storage := portmock.NewStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	tuc := portmock.NewTenantUseCaseMock(ctrl)
	fuc := portmock.NewFederatedLoginUseCaseMock(ctrl)
	aluc := portmock.NewAdminLogonUseCaseMock(ctrl)
	suc := portmock.NewSSOSessionUseCaseMock(ctrl)
	upuc := portmock.NewUserProfileUseCaseMock(ctrl)
	uruc := portmock.NewUserRegistrationUseCaseMock(ctrl)
	lauc := portmock.NewLocalAuthUseCaseMock(ctrl)

	adapter := NewHttpAdapter(tuc, auth, fuc, aluc, suc, upuc, uruc, lauc, nil, nil, nil, storage, crypto, "unittest", "admin-domain.com")
	return adapter, aluc, tuc, storage, suc
}

func TestHttpAdapter_AdminOIDC_Initiation_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, aluc, tuc, storage, suc := buildLocalAdminTestAdapter(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "admin-domain.com", Name: "Administrative Tenant", Scheme: "http", IsActive: true}

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetPartitionByAliasMock.Expect(minimock.AnyContext, tenantID, model.AdminPartitionAliasName).Return(&model.Partition{
		ID:        1,
		TenantID:  tenantID,
		Name:      "Sprezz Admin",
		AliasName: model.AdminPartitionAliasName,
	}, nil)

	suc.BuildSessionCookieMock.Optional().Set(func(ctx context.Context, cmd port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: "spz_session_" + model.AdminPartitionAliasName}, nil
	})
	pendingAdminFlow := model.SSOSession{ID: uuid.New(), TenantID: tenantID, PartitionID: 1, State: model.SSOSessionPending}
	suc.StartFlowMock.Set(func(ctx context.Context, cmd port.StartFlowCommand) (*port.StartedFlow, error) {
		if cmd.TenantID != tenantID || cmd.PartitionID != 1 {
			t.Errorf("the admin sign-in starts in the administrative partition, got %+v", cmd)
		}
		return &port.StartedFlow{
			Session: pendingAdminFlow,
			Cookie:  &port.CookieIntentResponse{CookieName: "spz_session_" + model.AdminPartitionAliasName, CookieValue: "pending-secret", MaxAge: 900},
		}, nil
	})

	aluc.InitiateAdminLogonMock.Expect(minimock.AnyContext, tenantID, pendingAdminFlow.ID, "http://admin-domain.com/oauth/federation/callback", "http://admin-domain.com/admin").Return(&port.InitiateFederatedLoginResponse{
		TargetRedirectURL: "https://admin.com/oauth/authorize?client_id=registered-client-id",
		StateToken:        "test-state-token",
	}, nil)

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Host = "admin-domain.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected status 302, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	location := rec.Header().Get("Location")
	if location != "https://admin.com/oauth/authorize?client_id=registered-client-id" {
		t.Errorf("expected redirect location, got %s", location)
	}

	var pending *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "spz_session_"+model.AdminPartitionAliasName && c.Value != "" {
			pending = c
		}
	}
	if pending == nil || pending.Value != "pending-secret" || !pending.HttpOnly || pending.MaxAge != 900 {
		t.Errorf("expected the pending session cookie to be set HttpOnly for 15 minutes, got %+v", pending)
	}
}

func TestHttpAdapter_AdminDashboard_AuthorizedSession_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, tuc, storage, ssoMock := buildLocalAdminTestAdapter(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "admin-domain.com", Name: "Administrative Tenant", Scheme: "http", IsActive: true}
	userUUID := uuid.New()
	adminPartitionID := int64(12)

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetPartitionByAliasMock.Expect(minimock.AnyContext, tenantID, model.AdminPartitionAliasName).Return(&model.Partition{
		ID:        adminPartitionID,
		TenantID:  tenantID,
		Name:      "Sprezz Admin",
		AliasName: model.AdminPartitionAliasName,
	}, nil)

	ssoMock.ResolveSessionMock.Set(func(ctx context.Context, tID uuid.UUID, value string) (*model.SSOSession, error) {
		if value != testSessionSecret || tID != tenantID {
			return nil, port.ErrSessionNotFound
		}
		return &model.SSOSession{ID: uuid.New(), TenantID: tenantID, PartitionID: adminPartitionID, UserProfileID: userUUID}, nil
	})

	ssoMock.BuildSessionCookieMock.Expect(minimock.AnyContext, port.CookieIntentCommand{
		TenantID:       tenantID,
		PartitionID:    adminPartitionID,
		LifecycleStage: "clear",
		RequestHost:    "admin-domain.com",
	}).Return(&port.CookieIntentResponse{
		CookieName: "spz_session_" + model.AdminPartitionAliasName,
	}, nil)

	storage.GetUserProfileByIDAndPartitionAliasMock.Expect(minimock.AnyContext, tenantID, model.AdminPartitionAliasName, userUUID).Return(&model.UserProfile{
		ID:                userUUID,
		TenantID:          tenantID,
		PartitionID:       adminPartitionID,
		Email:             "admin@sprezz.com",
		PreferredUsername: "admin@sprezz.com",
		Name:              "Main Admin",
		LifecycleState:    model.LifecycleActivated,
		Blocked:           false,
	}, nil)

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Host = "admin-domain.com"
	req.AddCookie(&http.Cookie{
		Name:  "spz_session_" + model.AdminPartitionAliasName,
		Value: testSessionSecret,
	})
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	if !strings.Contains(body, "Administrative Tenant") {
		t.Errorf("expected rendered dashboard to contain tenant name 'Administrative Tenant'")
	}
}

// =============================================================================
// Admin sign-in: starting one stores a session, so a browser without a cookie is limited
// =============================================================================

func TestHttpAdapter_AdminOIDC_Initiation_IsLimitedForABrowserWithoutACookie(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, aluc, tuc, storage, suc := buildLocalAdminTestAdapter(ctrl)
	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "admin-domain.com", Name: "Administrative Tenant", Scheme: "http", IsActive: true}
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) { return tenant, nil })
	storage.GetPartitionByAliasMock.Optional().Return(&model.Partition{ID: 1, TenantID: tenantID, AliasName: model.AdminPartitionAliasName}, nil)
	suc.BuildSessionCookieMock.Optional().Return(&port.CookieIntentResponse{CookieName: "spz_session_" + model.AdminPartitionAliasName}, nil)
	suc.StartFlowMock.Optional().Return(&port.StartedFlow{Session: model.SSOSession{ID: uuid.New()}}, nil)
	aluc.InitiateAdminLogonMock.Optional().Return(&port.InitiateFederatedLoginResponse{TargetRedirectURL: "https://admin.com/authorize"}, nil)
	adapter.WithRateLimiter(memory.NewRateLimiter(portmock.NewMockClock(time.Now()), 0), tight())
	visit := func() int {
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.Host = "admin-domain.com"
		req.RemoteAddr = "203.0.113.7:1"
		rec := httptest.NewRecorder()
		adapter.Router().ServeHTTP(rec, req)
		return rec.Code
	}

	assert.Equal(t, http.StatusFound, visit())
	assert.Equal(t, http.StatusFound, visit())
	assert.Equal(t, http.StatusTooManyRequests, visit())
	assert.Equal(t, uint64(2), suc.StartFlowAfterCounter(), "the limited visit stored no session")
}

const (
	e2eUpstreamIDToken = "upstream-id-token"
	e2eTenantHost      = "tenant.example.com"
	e2eAdminHost       = "admin.example.com"
	e2eUpstreamAuth    = "https://admin.example.com/oauth/authorize"
)

// fakeUpstream stands in for the admin tenant acting as the identity provider. It keeps one session of its own,
// which survives until the browser arrives at its end_session_endpoint with the ID token it issued: exactly what makes
// silent sign-in possible after the console alone has signed out.
type fakeUpstream struct {
	sessionOpen bool
}

func (u *fakeUpstream) endSession(idTokenHint string) {
	if idTokenHint == e2eUpstreamIDToken {
		u.sessionOpen = false
	}
}

func (u *fakeUpstream) hasSession() bool { return u.sessionOpen }

// completesSilently reports whether an authorize request would be answered with a code without asking for
// credentials, which is what a live session at the provider does.
func (u *fakeUpstream) completesSilently() bool { return u.sessionOpen }

// adminSignInWorld wires the real services over the in-memory store: a tenant created the way the platform creates
// every tenant (with its fixed sprezz_admin partition and its admin-sso provider), the real federation, admin logon
// and session services, and the real HTTP adapter. Only the upstream (the admin tenant acting as the identity
// provider) is stubbed, because it is another server.
type adminSignInWorld struct {
	t         *testing.T
	storage   *memory.Storage
	sso       *service.SSOSessionService
	handler   http.Handler
	tenant    *model.Tenant
	adminPart *model.Partition
	clock     *portmock.MockClock
	upstream  *fakeUpstream
	events    *recordingSink
}

func newAdminSignInWorld(t *testing.T) *adminSignInWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	ctx := context.Background()

	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))

	crypto := portmock.NewCryptoMock(ctrl)
	// The federation service asks the port for the PKCE challenge it sends upstream; the digest is checked in the adapter.
	crypto.PKCEChallengeMock.Optional().Set(func(verifier string) string { return "challenge-of-" + verifier })
	// The session service stores and looks up the hash of a session secret; it has to be the same value both times.
	crypto.HashSessionSecretMock.Optional().Set(func(secret string) []byte {
		sum := sha256.Sum256([]byte(secret))
		return sum[:]
	})
	crypto.VerifyExternalTokenWithProviderMock.Optional().Set(func(_ context.Context, token, _, _ string) (map[string]any, error) {
		return map[string]any{"sub": "upstream-admin-1", "email": "admin@example.com", "email_verified": true, "name": "Admin"}, nil
	})

	fedClient := portmock.NewFederationClientMock(ctrl)
	fedClient.FetchOIDCDiscoveryMetadataMock.Optional().Return(&model.OIDCDiscoveryMetadata{
		Issuer: "https://" + e2eAdminHost, AuthorizationEndpoint: e2eUpstreamAuth, EndSessionEndpoint: "https://" + e2eAdminHost + "/oauth/logout", TokenEndpoint: "https://admin.example.com/oauth/token",
		JwksURI: "https://admin.example.com/.well-known/jwks.json",
	}, nil)
	fedClient.ExchangeAuthorizationCodeMock.Optional().Return(&port.UpstreamTokenSet{AccessToken: "at", IDToken: e2eUpstreamIDToken, ExpiresIn: 900}, nil)

	idpService := service.NewIdentityProviderService(storage, storage, crypto, clock, fedClient)
	tenantService := service.NewTenantService(storage, storage, clock, idpService, "production", e2eAdminHost)

	tenant, err := tenantService.CreateTenant(ctx, port.CreateTenantCommand{TenantName: "Customer", DomainName: e2eTenantHost})
	require.NoError(t, err)
	adminPart, err := storage.GetPartitionByAlias(ctx, tenant.ID, model.AdminPartitionAliasName)
	require.NoError(t, err, "every tenant gets the fixed administrative partition")

	// The client of the admin-sso provider is registered on first use (DCR); here it is provisioned already.
	providers, err := storage.GetIdentityProviders(ctx, tenant.ID)
	require.NoError(t, err)
	for _, p := range providers {
		if p.Alias == "admin-sso" {
			p.Config.ClientID = "admin_ui"
			require.NoError(t, storage.CreateIdentityProvider(ctx, tenant.ID, p))
		}
	}

	validator := service.NewOAuthValidatorService(idpService)
	events := &recordingSink{}
	federation := service.NewFederationService(storage, fedClient, crypto, clock, idpService, validator).WithEvent(events)
	adminLogon := service.NewAdminLogonService(storage, storage, nil, crypto, fedClient, federation, clock, "production", e2eAdminHost).WithEvent(events)
	sso := service.NewSSOSessionService(storage, crypto, clock, "production", service.SSOSessionPolicy{}).WithEvent(events)

	adapter := NewHttpAdapter(tenantService, portmock.NewAuthUseCaseMock(ctrl), federation, adminLogon, sso,
		portmock.NewUserProfileUseCaseMock(ctrl), portmock.NewUserRegistrationUseCaseMock(ctrl), portmock.NewLocalAuthUseCaseMock(ctrl),
		nil, storage, nil, storage, crypto, "production", e2eAdminHost)

	return &adminSignInWorld{t: t, storage: storage, sso: sso, handler: adapter.Router(), tenant: tenant, adminPart: adminPart, clock: clock, upstream: &fakeUpstream{sessionOpen: true}, events: events}
}

// browser is a cookie jar that talks to the tenant host.
type browser struct {
	w       *adminSignInWorld
	cookies map[string]string
}

func (w *adminSignInWorld) newBrowser() *browser {
	return &browser{w: w, cookies: map[string]string{}}
}

func (b *browser) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = e2eTenantHost
	for name, value := range b.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	rec := httptest.NewRecorder()
	b.w.handler.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return rec
}

// startAdminSignIn opens the console, which starts the sign-in, and returns the state sent to the upstream.
func (b *browser) startAdminSignIn() string {
	b.w.t.Helper()
	rec := b.get("/admin")
	require.Equal(b.w.t, http.StatusFound, rec.Code, rec.Body.String())
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(b.w.t, err)
	require.Equal(b.w.t, e2eUpstreamAuth, location.Scheme+"://"+location.Host+location.Path, "the browser is sent to the upstream identity provider")
	state := location.Query().Get("state")
	require.NotEmpty(b.w.t, state)
	return state
}

func (b *browser) adminCookieName() string {
	return "__Host-spz_session_" + model.AdminPartitionAliasName
}

func TestAdminSignIn_TheDashboardSignsInThroughTheSharedFederationFlow(t *testing.T) {
	w := newAdminSignInWorld(t)
	browserA := w.newBrowser()

	// 1. Opening the console starts a sign-in: a pending session in the administrative partition.
	state := browserA.startAdminSignIn()
	pendingSecret := browserA.cookies[browserA.adminCookieName()]
	require.NotEmpty(t, pendingSecret, "the cookie is named after the fixed administrative partition")
	_, err := w.sso.ResolveSession(context.Background(), w.tenant.ID, pendingSecret)
	require.ErrorIs(t, err, port.ErrSessionNotFound, "a sign-in in progress authenticates nothing")
	assert.Equal(t, http.StatusFound, browserA.get("/admin").Code, "the console is still locked")

	// 2. The upstream sends the browser back to the same callback every upstream identity provider uses.
	rec := browserA.get(port.RouteFederationCallback + "?state=" + url.QueryEscape(state) + "&code=upstream-code")
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.Equal(t, "https://"+e2eTenantHost+port.RouteAdmin, rec.Header().Get("Location"))

	// 3. The session was promoted, into the administrative partition, under a fresh secret.
	signedInSecret := browserA.cookies[browserA.adminCookieName()]
	require.NotEmpty(t, signedInSecret)
	assert.NotEqual(t, pendingSecret, signedInSecret, "the secret of the flow is replaced at sign-in")
	session, err := w.sso.ResolveSession(context.Background(), w.tenant.ID, signedInSecret)
	require.NoError(t, err)
	assert.Equal(t, w.adminPart.ID, session.PartitionID, "the session lives in the sprezz_admin partition")
	assert.Equal(t, model.SSOSessionActive, session.State)

	// 4. The console accepts it.
	assert.Equal(t, http.StatusOK, browserA.get("/admin").Code, "the guard of the console accepts the promoted session")

	// 5. The cookie the flow ran under no longer opens anything.
	older := w.newBrowser()
	older.cookies[older.adminCookieName()] = pendingSecret
	assert.Equal(t, http.StatusFound, older.get("/admin").Code, "the old pending cookie does not open the console")
}

// The attack the binding closes: the callback URL of somebody's sign-in opened in another browser.
func TestAdminSignIn_ACallbackOpenedInAnotherBrowserSignsNobodyIn(t *testing.T) {
	w := newAdminSignInWorld(t)
	attacker := w.newBrowser()
	state := attacker.startAdminSignIn()
	callback := port.RouteFederationCallback + "?state=" + url.QueryEscape(state) + "&code=attackers-code"

	for name, victim := range map[string]*browser{"a browser with no cookies": w.newBrowser(), "a browser with its own pending sign-in": func() *browser {
		b := w.newBrowser()
		b.startAdminSignIn()
		return b
	}()} {
		t.Run(name, func(t *testing.T) {
			before := victim.cookies[victim.adminCookieName()]

			rec := victim.get(callback)

			require.Equal(t, http.StatusForbidden, rec.Code)
			assert.Equal(t, before, victim.cookies[victim.adminCookieName()], "the victim is not given a session")
			assert.Equal(t, http.StatusFound, victim.get("/admin").Code, "the victim is not signed in")
		})
	}

	// The refused attempts did not consume the state: the browser that started the sign-in can still finish it.
	rec := attacker.get(callback)
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.Equal(t, http.StatusOK, attacker.get("/admin").Code)
}

func TestAdminSignIn_ACallbackCanOnlyBeUsedOnce(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.newBrowser()
	state := b.startAdminSignIn()
	callback := port.RouteFederationCallback + "?state=" + url.QueryEscape(state) + "&code=c"
	staleCookie := b.cookies[b.adminCookieName()]
	require.Equal(t, http.StatusFound, b.get(callback).Code)

	replay := w.newBrowser()
	replay.cookies[replay.adminCookieName()] = staleCookie // the cookie of the flow, replayed

	assert.Equal(t, http.StatusForbidden, replay.get(callback).Code, "a replayed callback signs in nobody")
}

// The admin-sso provider is created in the administrative partition by CreateTenant. The console depends on it.
func TestAdminSignIn_TheAdminSSOProviderOfEveryTenantLivesInTheAdministrativePartition(t *testing.T) {
	w := newAdminSignInWorld(t)

	providers, err := w.storage.GetIdentityProviders(context.Background(), w.tenant.ID)
	require.NoError(t, err)
	var found bool
	for _, p := range providers {
		if p.Alias == "admin-sso" {
			found = true
			assert.Equal(t, w.adminPart.ID, p.PartitionID)
			assert.True(t, p.IsSystem)
		}
	}
	require.True(t, found)
}

// Opening the console again while the first sign-in is at the identity provider (a refresh, a second tab) must not
// strand it: the guard may not evict the pending cookie, and the same pending session serves both.
func TestAdminSignIn_ASecondVisitWhileSigningInKeepsTheSignInAlive(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.newBrowser()
	firstState := b.startAdminSignIn()
	pending := b.cookies[b.adminCookieName()]

	secondState := b.startAdminSignIn() // the second tab

	assert.Equal(t, pending, b.cookies[b.adminCookieName()], "the pending cookie is kept, not evicted or replaced")
	assert.NotEqual(t, firstState, secondState, "each visit has its own state")

	// Either tab can complete its sign-in, and the browser ends up signed in.
	rec := b.get(port.RouteFederationCallback + "?state=" + url.QueryEscape(firstState) + "&code=c")
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.Equal(t, http.StatusOK, b.get("/admin").Code)
}

// A session that has expired is evicted and replaced by a fresh sign-in, not kept.
func TestAdminSignIn_AnExpiredPendingSessionIsReplacedByAFreshOne(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.newBrowser()
	b.startAdminSignIn()
	dead := b.cookies[b.adminCookieName()]
	w.clock.Advance(16 * time.Minute)

	b.startAdminSignIn()

	assert.NotEqual(t, dead, b.cookies[b.adminCookieName()], "a dead pending session is replaced")
}

// setSingleLogout switches single logout on or off for the admin-sso provider of the tenant.
func (w *adminSignInWorld) setSingleLogout(on bool) {
	w.t.Helper()
	ctx := contextBackground()
	p, err := w.storage.GetIdentityProviderByAlias(ctx, w.tenant.ID, model.AdminSSOAliasName)
	require.NoError(w.t, err)
	p.Config.SLOEnabled = on
	require.NoError(w.t, w.storage.CreateIdentityProvider(ctx, w.tenant.ID, *p))
}

func contextBackground() context.Context { return context.Background() }

// The console is a public client of the admin tenant, which requires PKCE of it. The admin-sso provider every tenant gets
// has PKCE switched on explicitly, so a console sign-in never depends on the admin tenant's discovery document being
// fetched and read to find out that S256 is supported.
func TestAdminSignIn_TheAdminSSOProviderOfEveryTenantSendsPKCE(t *testing.T) {
	w := newAdminSignInWorld(t)

	provider, err := w.storage.GetIdentityProviderByAlias(context.Background(), w.tenant.ID, model.AdminSSOAliasName)
	require.NoError(t, err)

	assert.True(t, provider.Config.PkceEnabled)
}

// signedInBrowser signs a browser in to the console through the shared federation flow.
func (w *adminSignInWorld) signedInBrowser() *browser {
	w.t.Helper()
	b := w.newBrowser()
	state := b.startAdminSignIn()
	rec := b.get(port.RouteFederationCallback + "?state=" + url.QueryEscape(state) + "&code=c")
	require.Equal(w.t, http.StatusFound, rec.Code, rec.Body.String())
	require.Equal(w.t, http.StatusOK, b.get("/admin").Code)
	return b
}

// The console signs out by ending its own session and then the session at the identity provider it signed in
// through. Ending only its own would let the provider sign the browser straight back in (silent SSO), so the user
// would stay signed in after clicking sign out.
func TestAdminSignOut_EndsTheConsoleSessionAndSendsTheBrowserToTheIdentityProviderToEndItsSession(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()
	secret := b.cookies[b.adminCookieName()]

	rec := b.get("/admin/logout")

	require.Equal(t, http.StatusFound, rec.Code)
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https://"+e2eAdminHost+"/oauth/logout", location.Scheme+"://"+location.Host+location.Path,
		"the browser goes to the end_session_endpoint of the provider the console signed in through")
	assert.Equal(t, e2eUpstreamIDToken, location.Query().Get("id_token_hint"), "the ID token issued to the console identifies the session to end")
	assert.Equal(t, "https://"+e2eTenantHost+port.RouteAdmin, location.Query().Get("post_logout_redirect_uri"), "and the provider sends the browser back to the console")

	_, err = w.sso.ResolveSession(contextBackground(), w.tenant.ID, secret)
	require.ErrorIs(t, err, port.ErrSessionNotFound, "the session of the console is gone")
	assert.NotContains(t, b.cookies, b.adminCookieName(), "and its cookie is evicted")
}

func TestAdminSignOut_TheConsoleDoesNotOpenAgainWithoutCredentials(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	b.get("/admin/logout")
	w.upstream.endSession(e2eUpstreamIDToken) // the provider ends its session when the browser arrives at its end_session_endpoint

	rec := b.get("/admin")

	require.Equal(t, http.StatusFound, rec.Code, "the console starts a new sign-in")
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), e2eUpstreamAuth), "at the provider")
	assert.False(t, w.upstream.hasSession(), "which now has to ask for credentials, since its session is gone")

	// The cookie the browser holds now is the pending session of the new sign-in, which opens nothing.
	_, err := w.sso.ResolveSession(contextBackground(), w.tenant.ID, b.cookies[b.adminCookieName()])
	require.ErrorIs(t, err, port.ErrSessionNotFound)
}

// A provider with single logout switched off is only left through the console's own sign-out.
func TestAdminSignOut_WithoutSingleLogoutOnlyTheConsoleSessionEnds(t *testing.T) {
	w := newAdminSignInWorld(t)
	w.setSingleLogout(false)
	b := w.signedInBrowser()

	rec := b.get("/admin/logout")

	require.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, port.RouteAdmin, rec.Header().Get("Location"), "no detour through the provider")
}

func TestAdminSignOut_AFramedFrontChannelCallIsAnsweredWithoutARedirect(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	rec := b.get("/admin/logout?state=abc")

	assert.Equal(t, http.StatusOK, rec.Code, "the provider loads this in a hidden frame; redirecting it back would loop")
	assert.NotContains(t, b.cookies, b.adminCookieName())
}

func TestAdminSignOut_AnUnauthenticatedVisitIsJustSentToTheConsole(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.newBrowser()

	rec := b.get("/admin/logout")

	require.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, port.RouteAdmin, rec.Header().Get("Location"), "nothing to end, nobody to send away")
}

// The case from the console log: the user clicks sign out, the console ends its own session, and the provider
// (which still has a session) signs the browser straight back in through the federation callback. The provider must
// be told to end its session first, and the browser must then be asked for credentials.
func TestAdminSignOut_AfterSigningOutTheProviderNoLongerSignsTheBrowserBackIn(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	// 1. The click. The console ends its session and sends the browser to the provider's end_session_endpoint.
	rec := b.get("/admin/logout")
	require.Equal(t, http.StatusFound, rec.Code)
	endSession, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)

	// 2. The browser arrives at the provider with the hint it was given; the provider ends its session.
	w.upstream.endSession(endSession.Query().Get("id_token_hint"))
	require.False(t, w.upstream.hasSession(), "the provider's session is gone")

	// 3. The provider sends the browser back to the console. It has no session at either level.
	back := b.get("/admin")
	require.Equal(t, http.StatusFound, back.Code)
	authorize, err := url.Parse(back.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, e2eUpstreamAuth, authorize.Scheme+"://"+authorize.Host+authorize.Path)

	// 4. At the provider the browser has to sign in: nothing completes silently.
	assert.False(t, w.upstream.completesSilently(), "without a session at the provider there is no silent sign-in")

	// 5. And without that completion the console stays closed.
	_, err = w.sso.ResolveSession(contextBackground(), w.tenant.ID, b.cookies[b.adminCookieName()])
	require.ErrorIs(t, err, port.ErrSessionNotFound)
}

// The same click without single logout shows why it is needed: the provider's session survives, so it would complete
// the next sign-in silently and the console would open again.
func TestAdminSignOut_WithoutSingleLogoutTheProviderWouldSignTheBrowserBackIn(t *testing.T) {
	w := newAdminSignInWorld(t)
	w.setSingleLogout(false)
	b := w.signedInBrowser()

	b.get("/admin/logout") // no detour through the provider
	b.get("/admin")        // starts a new sign-in at the provider

	assert.True(t, w.upstream.completesSilently(), "the provider still has its session and would sign the browser straight back in")
}

// recordingSink is the audit sink of the console end-to-end tests.
type recordingSink struct {
	mu     sync.Mutex
	events []port.AuditEvent
}

func (r *recordingSink) Publish(_ context.Context, e port.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *recordingSink) of(kind model.AuditEventType) []port.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []port.AuditEvent
	for _, e := range r.events {
		if e.Type == kind {
			found = append(found, e)
		}
	}
	return found
}

// The whole story of a console session is in the trail, and tied together by the session ID: the sign-in when the session
// exists, and the sign-off when it is ended. The sign-off is published by the domain, through the handler.
func TestAdminSignOut_TheSignInAndTheSignOffAreInTheTrailOfTheSameSession(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	b.get("/admin/logout")

	signedOn := w.events.of(model.FederatedSignOnEvent)
	signedOff := w.events.of(model.SignOffEvent)
	require.Len(t, signedOn, 1, "the console signs in through the shared federation flow")
	require.Len(t, signedOff, 1)
	assert.Equal(t, signedOn[0].Details["session_id"], signedOff[0].Details["session_id"])
	assert.Equal(t, signedOn[0].Actor.ID, signedOff[0].Actor.ID, "the same person")
	assert.Equal(t, "console", signedOff[0].Details["via"])
	assert.Equal(t, model.AuditOutcomeSuccess, signedOff[0].Outcome)
}

// The provider's own call from a hidden frame signs the console out too, and says so.
func TestAdminSignOut_TheFrameOfTheProviderIsASignOffByFrontChannel(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	rec := b.get("/admin/logout?state=abc")

	require.Equal(t, http.StatusOK, rec.Code)
	signedOff := w.events.of(model.SignOffEvent)
	require.Len(t, signedOff, 1)
	assert.Equal(t, "front_channel", signedOff[0].Details["via"])
}

// A browser that holds no session signs nobody off.
func TestAdminSignOut_ABrowserWithoutASessionPublishesNoSignOff(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.newBrowser()

	b.get("/admin/logout")

	assert.Empty(t, w.events.of(model.SignOffEvent))
}
