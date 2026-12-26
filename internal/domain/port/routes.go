package port

// Shared operational route paths that the core domain logic must be aware of
// to calculate matching tenant whitelists, landing zones, or validation bounds.
const (
	// Core OAuth2 and OpenID Connect endpoints
	RouteWellKnownOAuthServer  = "/.well-known/oauth-authorization-server"
	RouteWellKnownOpenIDConfig = "/.well-known/openid-configuration"
	RouteWellKnownKeys         = "/.well-known/jwks.json"
	RouteAuthorize             = "/oauth/authorize"
	RouteToken                 = "/oauth/token"
	RouteUserInfo              = "/oauth/userinfo"
	RouteRegister              = "/oauth/register"
	RouteRevoke                = "/oauth/revoke"
	RouteIntrospect            = "/oauth/introspect"
	RouteLogout                = "/oauth/logout"
	RoutePAR                   = "/oauth/par"
	RouteFederationCallback    = "/oauth/federation/callback"

	// Probes for the load balancer and the orchestrator. They belong to no tenant and sit outside the host gate.
	RouteHealth = "/healthz"
	RouteReady  = "/readyz"

	// Core web application routes
	RouteRoot      = "/"
	RouteWebLogin  = "/login"
	RouteWebLogout = "/logout"
	RouteWebSignUp = "/sign-up"

	// Profile routes
	RouteWebProfile           = "/profile"
	RouteWebProfilePassword   = "/password"
	RouteWebProfileEmail      = "/email"
	RouteWebProfileName       = "/name"
	RouteWebProfileIdentities = "/identities"

	// Administrative routes for the internal management console
	RouteAdmin                     = "/admin"
	RouteAdminLogout               = "/logout"
	RouteAdminDashboard            = "/dashboard"
	RouteAdminApplications         = "/applications"
	RouteAdminApplicationsProfiles = "/profiles"
	RouteAdminApplicationsGroups   = "/groups"
	RouteAdminIdentityProviders    = "/idps"
	RouteAdminUsers                = "/users"
	RouteAdminUsersIdentities      = "/identities"
	RouteAdminTenants              = "/tenants"
)
