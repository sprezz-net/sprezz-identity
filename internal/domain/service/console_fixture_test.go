package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const consoleTestAdminHost = "admin.example.com"

// consoleWorld is the administrative tenant, bootstrapped the way the server does it, over the in-memory store, plus
// the tenant service that creates the tenants whose consoles sign in through it.
type consoleWorld struct {
	storage *memory.Storage
	svc     *TenantService
	admin   *model.Tenant
	clock   *portmock.MockClock
}

func newConsoleWorld(t *testing.T) *consoleWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	ctx := context.Background()

	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	idpService := NewIdentityProviderService(storage, storage, portmock.NewCryptoMock(ctrl), clock, nil)
	tenants := NewTenantService(storage, storage, clock, idpService, "production", consoleTestAdminHost)

	admin, err := NewTenantBootstrapService(storage, storage, tenants, clock, "production").BootstrapAdminTenant(ctx, consoleTestAdminHost)
	require.NoError(t, err)
	return &consoleWorld{storage: storage, svc: tenants, admin: admin, clock: clock}
}

func (w *consoleWorld) createTenant(t *testing.T, domain string) *model.Tenant {
	t.Helper()
	tenant, err := w.svc.CreateTenant(context.Background(), port.CreateTenantCommand{TenantName: domain, DomainName: domain})
	require.NoError(t, err)
	return tenant
}

func (w *consoleWorld) consoleGroup(t *testing.T, tenant *model.Tenant) (*model.ApplicationGroup, error) {
	t.Helper()
	return w.storage.GetGroupByName(context.Background(), w.admin.ID, model.ConsoleGroupName(tenant.ID))
}

// consoleSignIn runs the first sign-in of the console of a tenant through the real admin logon service, the real
// dynamic client registration of the administrative tenant and the real storage: no client is provisioned up front.
// Only what leaves the process (signing and verifying the software statement, the federation hop) is a mock.
type consoleSignIn struct {
	world  *consoleWorld
	logon  *AdminLogonService
	signed *model.SoftwareStatementClaims
}

func newConsoleSignIn(t *testing.T, w *consoleWorld) *consoleSignIn {
	t.Helper()
	ctrl := minimock.NewController(t)
	s := &consoleSignIn{world: w}

	crypto := portmock.NewCryptoMock(ctrl)
	crypto.SignSoftwareStatementMock.Optional().Set(func(_ context.Context, issuer, _ string, claims model.SoftwareStatementClaims, issuedAt, _, _ time.Time) (string, error) {
		claims.Issuer, claims.IssuedAt = issuer, issuedAt.Unix()
		s.signed = &claims
		return "signed-statement", nil
	})
	crypto.DecodeAndVerifySoftwareStatementMock.Optional().Set(func(context.Context, *model.Tenant, string) (*model.SoftwareStatementClaims, error) {
		return s.signed, nil
	})
	crypto.HashCredentialMock.Optional().Return("hash", nil)

	fedLogin := portmock.NewFederatedLoginUseCaseMock(ctrl)
	fedLogin.InitiateFederatedLoginMock.Optional().Return(&port.InitiateFederatedLoginResponse{TargetRedirectURL: "https://admin.example.com/oauth/authorize"}, nil)

	idpService := NewIdentityProviderService(w.storage, w.storage, crypto, w.clock, nil)
	oauth := NewOAuthService(w.storage, crypto, nil, nil, w.clock, nil, NewOAuthValidatorService(idpService))
	s.logon = NewAdminLogonService(w.storage, w.storage, oauth, crypto, portmock.NewFederationClientMock(ctrl), fedLogin, w.clock, "production", consoleTestAdminHost)
	return s
}

func (s *consoleSignIn) signIn(tenant *model.Tenant, callback string) error {
	_, err := s.logon.InitiateAdminLogon(context.Background(), tenant.ID, tenant.ID, callback, tenant.GetBaseURI()+port.RouteAdmin)
	return err
}

// adminLogout runs the end-session endpoint of the administrative tenant, which is where the console of every other
// tenant is sent when it signs out. The hint is the ID token the administrative tenant issued to that console, so its
// audience is the client the console registered.
func (w *consoleWorld) adminLogout(t *testing.T, clientID, postLogoutURI string) string {
	t.Helper()
	ctrl := minimock.NewController(t)
	crypto := portmock.NewCryptoMock(ctrl)
	crypto.VerifyLogoutHintMock.Return(map[string]any{"sid": uuid.NewString(), "sub": uuid.NewString(), "aud": clientID}, nil)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	sso.RevokeSessionMock.Optional().Return(nil)
	sso.BuildSessionCookieMock.Optional().Return(&port.CookieIntentResponse{CookieName: "spz_session_default", MaxAge: -1}, nil)
	idpService := NewIdentityProviderService(w.storage, w.storage, crypto, w.clock, nil)
	oauth := NewOAuthService(w.storage, crypto, nil, nil, w.clock, sso, NewOAuthValidatorService(idpService))

	res, err := oauth.ProcessLogoutRequest(context.Background(), port.LogoutRequestCommand{
		TenantID: w.admin.ID, IDTokenHint: "console-id-token", PostLogoutRedirectURI: postLogoutURI, Confirmed: true,
	})
	require.NoError(t, err)
	return res.PostLogoutRedirectURI
}

// registeredConsoleClient signs the console of a tenant in for the first time and returns the client it registered.
func (w *consoleWorld) registeredConsoleClient(t *testing.T, tenant *model.Tenant) string {
	t.Helper()
	s := newConsoleSignIn(t, w)
	require.NoError(t, s.signIn(tenant, tenant.GetBaseURI()+port.RouteFederationCallback))
	provider, err := w.storage.GetIdentityProviderByAlias(context.Background(), tenant.ID, model.AdminSSOAliasName)
	require.NoError(t, err)
	require.NotEmpty(t, provider.Config.ClientID)
	return provider.Config.ClientID
}
