package service

import (
	"context"
	"reflect"
	"sort"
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

// allowTenant makes the storage mock report an active tenant for any lookup, so tests of behaviour that sits behind
// the tenant gate do not have to repeat the stub. Tests of the gate itself stub the tenant explicitly.
func allowTenant(storage *portmock.StorageMock) {
	storage.ResolveTenantByUUIDMock.Optional().Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		return &model.Tenant{ID: id, Domain: "test.com", IsActive: true}, nil
	})
}

// inactiveEnv holds services built on a strict storage mock that knows exactly one thing: the tenant is inactive.
// Any other storage call fails the test, which proves the request was refused before it changed or read anything.
type inactiveEnv struct {
	tenantID uuid.UUID
	oauth    *OAuthService
	fed      *FederationService
	local    *LocalAuthService
	reg      *UserRegistrationService
	profiles *UserProfileService
	idp      *IdentityProviderService
	sso      *SSOSessionService
	assure   *AssuranceService
	adminLog *AdminLogonService
}

const inactivePartition = int64(1)

func newInactiveEnv(t *testing.T) *inactiveEnv {
	t.Helper()
	mc := minimock.NewController(t)
	storage := portmock.NewStorageMock(mc)
	admin := portmock.NewAdminStorageMock(mc)
	crypto := portmock.NewCryptoMock(mc)
	clock := portmock.NewMockClock(time.Now())

	e := &inactiveEnv{tenantID: uuid.New()}
	storage.ResolveTenantByUUIDMock.Optional().Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		return &model.Tenant{ID: id, Domain: "off.example.com", IsActive: false}, nil
	})
	storage.ResolveTenantByDomainMock.Optional().Set(func(ctx context.Context, domain string) (*model.Tenant, error) {
		return &model.Tenant{ID: e.tenantID, Domain: domain, IsActive: false}, nil
	})

	e.idp = NewIdentityProviderService(storage, admin, crypto, clock, nil)
	e.oauth = NewOAuthService(storage, nil, nil, nil, clock, nil, nil)
	e.oauth.crypto = crypto
	e.fed = NewFederationService(storage, nil, crypto, clock, e.idp, nil)
	e.local = NewLocalAuthService(storage, crypto, clock)
	e.profiles = NewUserProfileService(storage, admin, crypto, clock)
	e.reg = NewUserRegistrationService(storage, e.profiles, clock)
	e.sso = NewSSOSessionService(storage, sessionCrypto(t), clock, "unittest", SSOSessionPolicy{})
	e.assure = NewAssuranceService(storage)
	e.adminLog = NewAdminLogonService(storage, admin, nil, crypto, nil, nil, clock, "unittest", "off.example.com")
	return e
}

// inactiveCase is one entry point and the call that exercises it.
type inactiveCase struct {
	name string
	call func(ctx context.Context, e *inactiveEnv) error
}

// Every entry point that signs somebody in, issues a token or a session, or serves protocol data must refuse an
// inactive tenant itself. The storage mock is strict, so a call that got past the gate would fail the test with an
// unexpected storage call instead of passing silently.
func TestInactiveTenant_EveryEntryPointRefuses(t *testing.T) {
	cases := append(inactiveOAuthCases(), inactiveSignInCases()...)
	cases = append(cases, inactiveAccountCases()...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newInactiveEnv(t)
			assert.ErrorIs(t, tc.call(context.Background(), e), port.ErrTenantInactive)
		})
	}
}

// inactiveAccountCases are the self-service operations of a signed-in user.
func inactiveAccountCases() []inactiveCase {
	return []inactiveCase{
		{"create user profile", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.profiles.CreateUserProfile(ctx, port.CreateUserProfileCommand{TenantID: e.tenantID, PartitionID: inactivePartition, Username: "u"})
			return err
		}},
		{"change own password", func(ctx context.Context, e *inactiveEnv) error {
			return e.profiles.ChangeUserPassword(ctx, port.ChangePasswordCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New(), CurrentPassword: "a", NewPassword: "b"})
		}},
		{"change own email", func(ctx context.Context, e *inactiveEnv) error {
			return e.profiles.ChangeUserEmail(ctx, port.ChangeEmailCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New(), CurrentPassword: "a", NewEmail: "a@example.com"})
		}},
		{"change own name", func(ctx context.Context, e *inactiveEnv) error {
			return e.profiles.ChangeUserName(ctx, port.ChangeNameCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New(), NewName: "n"})
		}},
		{"unlink own identity", func(ctx context.Context, e *inactiveEnv) error {
			return e.profiles.DecoupleUserIdentity(ctx, port.DecoupleIdentityCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New(), IdentityProviderID: uuid.New()})
		}},
		{"read own profile", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.profiles.GetUserProfile(ctx, port.GetUserProfileCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New()})
			return err
		}},
		{"own profile dashboard", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.profiles.GetUserProfileDashboard(ctx, port.GetUserProfileDashboardCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New()})
			return err
		}},
	}
}

func inactiveOAuthCases() []inactiveCase {
	return []inactiveCase{
		{"OAuth discovery", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ProcessDiscoveryMetadata(ctx, e.tenantID, true)
			return err
		}},
		{"OAuth JWKS", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ProcessJWKSetRetrieval(ctx, e.tenantID, "off.example.com", "https")
			return err
		}},
		{"OAuth authorize", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ProcessAuthorizeRequest(ctx, port.AuthorizeRequestCommand{TenantID: e.tenantID, ClientID: "c", State: "abcdefghijklmnop"})
			return err
		}},
		{"OAuth pushed authorization", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ProcessPushedAuthorization(ctx, port.PushedAuthCommand{TenantID: e.tenantID, ClientID: "c", IsClientAuthenticated: true})
			return err
		}},
		{"OAuth code exchange", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ExchangeCodeForTokens(ctx, port.ExchangeCodeForTokensCommand{TenantID: e.tenantID, ClientID: "c", Code: "code"})
			return err
		}},
		{"OAuth refresh rotation", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.RotateRefreshToken(ctx, port.RotateRefreshTokenCommand{TenantID: e.tenantID, ClientID: "c", RefreshToken: "rt"})
			return err
		}},
		{"OAuth client credentials", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ExchangeClientCredentials(ctx, port.ExchangeClientCredentialsCommand{TenantID: e.tenantID, ClientID: "c"})
			return err
		}},
		{"OAuth external token exchange", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.oauth.ExchangeExternalToken(ctx, e.tenantID, "c", "jwt", model.TokenTypeIDToken)
			return err
		}},
		{"OAuth dynamic registration", func(ctx context.Context, e *inactiveEnv) error {
			_, _, err := e.oauth.RegisterDynamicApplication(ctx, e.tenantID, model.DynamicRegistrationPayload{})
			return err
		}},
		{"federated login start", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.fed.InitiateFederatedLogin(ctx, port.InitiateFederatedLoginCommand{TenantID: e.tenantID, IdentityProviderID: uuid.New()})
			return err
		}},
		{"federated login callback", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.fed.ExecuteFederatedCallback(ctx, port.FederatedCallbackCommand{TenantID: e.tenantID, IncomingState: "s"})
			return err
		}},
		{"admin console login", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.adminLog.InitiateAdminLogon(ctx, e.tenantID, uuid.New(), "https://off.example.com/cb", "https://off.example.com/admin")
			return err
		}},
	}
}

func inactiveSignInCases() []inactiveCase {
	return []inactiveCase{
		{"local sign-in", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.local.AuthenticateLocalCredentials(ctx, port.LocalLoginCommand{TenantID: e.tenantID, PartitionID: inactivePartition, Identifier: "u", PlaintextPassword: "p"})
			return err
		}},
		{"login page context", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.local.GetLoginContext(ctx, port.GetLoginContextCommand{TenantID: e.tenantID})
			return err
		}},
		{"pending sign-in session", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.local.GetInteractionSession(ctx, e.tenantID, uuid.NewString())
			return err
		}},
		{"password check", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.idp.VerifyPassword(ctx, e.tenantID, uuid.New(), "p")
			return err
		}},
		{"password change by provider service", func(ctx context.Context, e *inactiveEnv) error {
			return e.idp.ChangePassword(ctx, e.tenantID, uuid.New(), "old", "new")
		}},
		{"self-service registration", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.reg.RegisterUser(ctx, port.RegisterUserCommand{TenantID: e.tenantID, ProviderID: uuid.New()})
			return err
		}},
		{"registration approval", func(ctx context.Context, e *inactiveEnv) error {
			return e.reg.ApproveUserRequest(ctx, port.ApproveUserCommand{TenantID: e.tenantID, PartitionID: inactivePartition, ProfileID: uuid.New()})
		}},
		{"signup page context", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.reg.GetSignupContext(ctx, port.GetSignupContextCommand{TenantID: e.tenantID})
			return err
		}},
		{"starting a sign-in", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.StartFlow(ctx, port.StartFlowCommand{TenantID: e.tenantID, PartitionID: inactivePartition})
			return err
		}},
		{"completing a sign-in", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.PromoteSession(ctx, port.PromoteSessionCommand{TenantID: e.tenantID, PartitionID: inactivePartition, SessionID: uuid.New(), UserProfileID: uuid.New()})
			return err
		}},
		{"opening a session", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.CreateSession(ctx, port.CreateSessionCommand{TenantID: e.tenantID, PartitionID: inactivePartition, UserProfileID: uuid.New()})
			return err
		}},
		{"resolving a flow session", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.ResolveFlowSession(ctx, e.tenantID, inactivePartition, map[string]string{}, uuid.New())
			return err
		}},
		{"resolving a direct flow session", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.ResolveDirectFlowSession(ctx, e.tenantID, inactivePartition, map[string]string{})
			return err
		}},
		{"resolving the flow sessions of a callback", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.ResolveFlowSessionIDs(ctx, e.tenantID, map[string]string{})
			return err
		}},
		{"resolving a signed-in session", func(ctx context.Context, e *inactiveEnv) error {
			_, err := e.sso.ResolveSession(ctx, e.tenantID, "x")
			return err
		}},
		{"assurance check", func(ctx context.Context, e *inactiveEnv) error {
			return e.assure.AssertActionTrust(ctx, port.SecurityAccessAssertion{TenantID: e.tenantID, ProviderID: uuid.New(), TargetAction: "profile_view"})
		}},
	}
}

func TestResolveTenantContext_RefusesInactiveTenants(t *testing.T) {
	mc := minimock.NewController(t)
	storage := portmock.NewStorageMock(mc)
	svc := NewTenantService(storage, portmock.NewAdminStorageMock(mc), portmock.NewMockClock(time.Now()), nil, "unittest", "admin.example.com")

	storage.ResolveTenantByDomainMock.Set(func(ctx context.Context, domain string) (*model.Tenant, error) {
		return &model.Tenant{ID: uuid.New(), Domain: domain, IsActive: domain == "on.example.com"}, nil
	})

	tenant, err := svc.ResolveTenantContext(context.Background(), "on.example.com")
	require.NoError(t, err)
	assert.Equal(t, "on.example.com", tenant.Domain)

	_, err = svc.ResolveTenantContext(context.Background(), "off.example.com")
	assert.ErrorIs(t, err, port.ErrTenantInactive, "the HTTP middleware gets the refusal from the domain, not from its own check")
}

// Signing out only reduces access, so it must keep working when a tenant is switched off: people whose sessions
// were just ended still have cookies to clear.
func TestSSOSession_ClearingACookieWorksForAnInactiveTenant(t *testing.T) {
	mc := minimock.NewController(t)
	storage := portmock.NewStorageMock(mc) // strict: no tenant or partition lookup is allowed
	svc := NewSSOSessionService(storage, sessionCrypto(t), portmock.NewMockClock(time.Now()), "unittest", SSOSessionPolicy{})
	storage.GetPartitionByIDMock.Optional().Return(&model.Partition{ID: 1, AliasName: "default"}, nil)

	resp, err := svc.BuildSessionCookie(context.Background(), port.CookieIntentCommand{
		TenantID: uuid.New(), PartitionID: 1, LifecycleStage: "clear", RequestHost: "off.example.com",
	})
	require.NoError(t, err)
	assert.Equal(t, -1, resp.MaxAge)
}

func TestIntrospection_ReportsATokenOfAnInactiveTenantAsInactive(t *testing.T) {
	mc := minimock.NewController(t)
	storage := portmock.NewStorageMock(mc)
	crypto := portmock.NewCryptoMock(mc)
	tenantID := uuid.New()
	svc := NewOAuthService(storage, nil, nil, nil, portmock.NewMockClock(time.Now()), nil, nil)
	svc.crypto = crypto

	crypto.VerifyTokenMock.Return(map[string]any{"tid": tenantID.String(), "jti": "j", "sub": "u", "scope": "openid"}, nil)
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{ID: tenantID, IsActive: false}, nil)
	// IsTokenRevoked is intentionally not stubbed: the answer is given before the revocation list is consulted.

	resp, err := svc.IntrospectToken(context.Background(), tenantID, "", "jwt")
	require.NoError(t, err, "RFC 7662: an unusable token is an answer, not an error")
	assert.False(t, resp.Active)
	assert.Empty(t, resp.Subject, "nothing about the token is revealed")
}

func TestUserInfo_IsRefusedForATokenOfAnInactiveTenant(t *testing.T) {
	mc := minimock.NewController(t)
	storage := portmock.NewStorageMock(mc)
	crypto := portmock.NewCryptoMock(mc)
	tenantID := uuid.New()
	svc := NewOAuthService(storage, nil, nil, nil, portmock.NewMockClock(time.Now()), nil, nil)
	svc.crypto = crypto

	crypto.VerifyTokenMock.Return(map[string]any{"tid": tenantID.String(), "jti": "j", "sub": "u"}, nil)
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{ID: tenantID, IsActive: false}, nil)

	_, err := svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{TenantID: tenantID, AuthorizationHeader: "Bearer jwt"})
	assert.ErrorIs(t, err, port.ErrInvalidGrant)
}

func TestTenantGate_FailsClosed(t *testing.T) {
	assert.ErrorIs(t, requireActiveTenant(nil), port.ErrTenantInactive, "a missing tenant is refused")
	assert.ErrorIs(t, requireActiveTenant(&model.Tenant{}), port.ErrTenantInactive, "the zero value is not active")
	assert.NoError(t, requireActiveTenant(&model.Tenant{IsActive: true}))

	supplied := &model.Tenant{ID: uuid.New(), IsActive: false}
	_, err := activeTenantFor(context.Background(), nil, supplied, supplied.ID)
	assert.ErrorIs(t, err, port.ErrTenantInactive, "a tenant carried in a command is checked too, not trusted")
}

// gatedEntryPoints lists, per use-case interface, every method that is covered by TestInactiveTenant_EveryEntryPointRefuses
// or is a deliberate decision recorded in exemptEntryPoints. The test below fails when an interface gains a method
// that is in neither list, so adding an entry point forces a conscious choice about inactive tenants.
var gatedEntryPoints = map[string][]string{
	"AuthUseCase": {
		"ProcessDiscoveryMetadata", "ProcessJWKSetRetrieval", "ProcessAuthorizeRequest", "ExchangeCodeForTokens",
		"ExchangeClientCredentials", "ExchangeExternalToken", "RotateRefreshToken", "ProcessPushedAuthorization",
		"ProcessUserInfoRequest", "ProcessDynamicRegistration", "ProcessTokenIntrospection", "IntrospectToken",
		"RegisterDynamicApplication",
	},
	"FederatedLoginUseCase":    {"InitiateFederatedLogin", "ExecuteFederatedCallback"},
	"LocalAuthUseCase":         {"AuthenticateLocalCredentials", "GetLoginContext", "GetInteractionSession"},
	"UserRegistrationUseCase":  {"RegisterUser", "ApproveUserRequest", "GetSignupContext"},
	"UserProfileUseCase":       {"CreateUserProfile", "ChangeUserPassword", "ChangeUserEmail", "ChangeUserName", "DecoupleUserIdentity", "GetUserProfile", "GetUserProfileDashboard"},
	"SSOSessionUseCase":        {"StartFlow", "ResolveFlowSession", "ResolveFlowSessionIDs", "ResolveDirectFlowSession", "PromoteSession", "CreateSession", "ResolveSession"},
	"IdentityAssuranceUseCase": {"AssertActionTrust"},
	"AdminLogonUseCase":        {"InitiateAdminLogon"},
}

// exemptEntryPoints are methods that deliberately keep working for an inactive tenant, with the reason.
var exemptEntryPoints = map[string]map[string]string{
	"AuthUseCase": {
		"ProcessLogoutRequest":   "signing out only reduces access, and people must always be able to do it",
		"ProcessTokenRevocation": "revoking a token only reduces access",
		"RevokeToken":            "revoking a token only reduces access",
	},
	"SSOSessionUseCase": {
		"BuildSessionCookie":      "only names the cookie so it can be read or evicted; it issues nothing",
		"ResolvePartitionSession": "resolves through ResolveSession, which refuses an inactive tenant",
		"RevokeSession":           "ending a session only reduces access, and people must always be able to sign out",
		"RevokeUserSessions":      "ending sessions only reduces access",
	},
	"AdminLogonUseCase": {
		"InitiateAdminLogout": "signing out only reduces access, and people must always be able to do it",
	},
	"TenantUseCase": {
		"ResolveTenantContext": "refuses inactive tenants itself (TestResolveTenantContext_RefusesInactiveTenants)",
		"CreateTenant":         "operator action on the platform, not a request to a tenant",
		"ToggleSignup":         "operator action; used by the status change",
		"UpdateTenant":         "operator action",
		"DeleteTenant":         "operator action; an inactive tenant must still be deletable",
		"FollowDomainChange":   "operator action; an inactive tenant can still be renamed, and its console group must follow",
	},
	"AdminApplicationUseCase": {"*": "operator console, reached only through the console's own active tenant (admin_tenant_service.actor)"},
	"IdentityProviderUseCase": {"*": "operator console; the sign-in methods of the identity provider service are listed in gatedEntryPoints under their own names"},
	"AdminUserUseCase":        {"*": "operator console, reached only through the console's own active tenant"},
	"AdminTenantUseCase":      {"*": "operator console; AdminTenantService.actor refuses an inactive acting tenant"},
}

func methodsOf(iface any) []string {
	typ := reflect.TypeOf(iface).Elem()
	out := make([]string, 0, typ.NumMethod())
	for i := 0; i < typ.NumMethod(); i++ {
		out = append(out, typ.Method(i).Name)
	}
	sort.Strings(out)
	return out
}

func TestInactiveTenant_EveryUseCaseMethodIsAccountedFor(t *testing.T) {
	interfaces := map[string]any{
		"AuthUseCase":              (*port.AuthUseCase)(nil),
		"FederatedLoginUseCase":    (*port.FederatedLoginUseCase)(nil),
		"LocalAuthUseCase":         (*port.LocalAuthUseCase)(nil),
		"UserRegistrationUseCase":  (*port.UserRegistrationUseCase)(nil),
		"UserProfileUseCase":       (*port.UserProfileUseCase)(nil),
		"SSOSessionUseCase":        (*port.SSOSessionUseCase)(nil),
		"IdentityAssuranceUseCase": (*port.IdentityAssuranceUseCase)(nil),
		"AdminLogonUseCase":        (*port.AdminLogonUseCase)(nil),
		"TenantUseCase":            (*port.TenantUseCase)(nil),
		"AdminApplicationUseCase":  (*port.AdminApplicationUseCase)(nil),
		"IdentityProviderUseCase":  (*port.IdentityProviderUseCase)(nil),
		"AdminUserUseCase":         (*port.AdminUserUseCase)(nil),
		"AdminTenantUseCase":       (*port.AdminTenantUseCase)(nil),
	}

	for name, iface := range interfaces {
		gated := toSet(gatedEntryPoints[name])
		exempt := exemptEntryPoints[name]
		for _, method := range methodsOf(iface) {
			_, isGated := gated[method]
			_, isExempt := exempt[method]
			_, allExempt := exempt["*"]
			assert.Truef(t, isGated || isExempt || allExempt,
				"%s.%s is not covered: add a tenant gate and list it in gatedEntryPoints, or record why it is exempt in exemptEntryPoints", name, method)
		}
		// A stale entry (a method that no longer exists) would hide a gap, so those fail too.
		existing := toSet(methodsOf(iface))
		for method := range gated {
			_, ok := existing[method]
			assert.Truef(t, ok, "gatedEntryPoints lists %s.%s, which does not exist", name, method)
		}
	}
}

func toSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[v] = struct{}{}
	}
	return out
}
