package http

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/assets"

	"github.com/a-h/templ"
	"github.com/go-chi/chi/v5"
)

type HttpAdapter struct {
	tenantUseCase           port.TenantUseCase
	tenantService           port.TenantUseCase
	authUseCase             port.AuthUseCase
	federatedUseCase        port.FederatedLoginUseCase
	adminLogonUseCase       port.AdminLogonUseCase
	ssoUseCase              port.SSOSessionUseCase
	userProfileUseCase      port.UserProfileUseCase
	userRegistrationUseCase port.UserRegistrationUseCase
	localAuthUseCase        port.LocalAuthUseCase
	adminApplicationUseCase port.AdminApplicationUseCase
	adminUserUseCase        port.AdminUserUseCase
	adminTenantUseCase      port.AdminTenantUseCase
	adminStorage            port.AdminStorage
	idpService              port.IdentityProviderUseCase
	storagePort             port.Storage
	cryptoPort              port.Crypto
	router                  chi.Router
	rates                   *rateGate
	audit                   port.Event
	proxies                 *proxyTrust
	bodies                  *bodyGate
	appEnv                  string
	adminDomain             string
	hsts                    string
	readiness               port.ReadinessChecker
}

// WithAdminUserUseCase wires the use case behind the admin Users pages. It is a separate call so the constructor
// signature, which every test and the composition root use, stays unchanged.
func (h *HttpAdapter) WithAdminUserUseCase(uc port.AdminUserUseCase) *HttpAdapter {
	h.adminUserUseCase = uc
	return h
}

// WithAdminTenantUseCase wires the use case behind the admin Tenants pages.
func (h *HttpAdapter) WithAdminTenantUseCase(uc port.AdminTenantUseCase) *HttpAdapter {
	h.adminTenantUseCase = uc
	return h
}

// WithRateLimiter switches on rate limiting: what an attacker can try again and again (password guesses, failed client
// authentication, account creation, new browser sessions) is counted per address and refused past the policy. It is a
// separate call, like the other With... methods, so the constructor stays as it is. Call it before Router is used.
func (h *HttpAdapter) WithRateLimiter(limiter port.RateLimiter, policy port.RateLimitPolicy) *HttpAdapter {
	h.rates.configure(limiter, policy)
	return h
}

// WithAudit gives the adapter the place where what it refuses (rate limits, failed client authentication) is published
// as audit events, and has every request carry where it came from, so that the services can record it too. Call it
// before Router is used.
func (h *HttpAdapter) WithAudit(e port.Event) *HttpAdapter {
	h.rates.audit = e
	h.rates.admin = &adminTenantSource{domain: h.adminDomain, storage: h.storagePort, clock: time.Now}
	h.audit = e
	return h
}

// requestSource puts the address, user agent and request id of the request on its context, for the audit events that
// the services publish. The address is the one the rate limits use, so trusted proxies are taken into account.
func (h *HttpAdapter) requestSource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.audit == nil {
			next.ServeHTTP(w, r)
			return
		}
		ctx := withRefusalGate(r.Context(), h.rates)
		ctx = port.WithRequestSource(ctx, port.RequestSource{
			IP:        h.proxies.clientAddress(r),
			UserAgent: r.UserAgent(),
			RequestID: r.Header.Get("X-Request-Id"),
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithTrustedProxies says which reverse proxies stand in front of the server, as networks. What a proxy says about a
// request (the address of the client, the scheme it used) is believed only when the connection comes from one of them;
// with none, every header of that kind is ignored. Call it before Router is used.
func (h *HttpAdapter) WithTrustedProxies(networks []netip.Prefix) *HttpAdapter {
	h.proxies.set(networks)
	return h
}

// WithBodyLimits sets how large a request body may be, per kind of route. Without it a fresh adapter uses the defaults of
// the configuration, so no body is ever read without a cap. Call it before Router is used.
func (h *HttpAdapter) WithBodyLimits(l port.BodyLimits) *HttpAdapter {
	h.bodies.configure(l)
	return h
}

func NewHttpAdapter(
	tuc port.TenantUseCase,
	auc port.AuthUseCase,
	fuc port.FederatedLoginUseCase,
	aluc port.AdminLogonUseCase,
	suc port.SSOSessionUseCase,
	upuc port.UserProfileUseCase,
	uruc port.UserRegistrationUseCase,
	lauc port.LocalAuthUseCase,
	aauc port.AdminApplicationUseCase,
	as port.AdminStorage,
	idp port.IdentityProviderUseCase,
	s port.Storage,
	c port.Crypto,
	appEnv string,
	adminDomain string,
) *HttpAdapter {
	h := &HttpAdapter{
		tenantUseCase:           tuc,
		tenantService:           tuc,
		authUseCase:             auc,
		federatedUseCase:        fuc,
		adminLogonUseCase:       aluc,
		ssoUseCase:              suc,
		userProfileUseCase:      upuc,
		userRegistrationUseCase: uruc,
		localAuthUseCase:        lauc,
		adminApplicationUseCase: aauc,
		adminStorage:            as,
		idpService:              idp,
		storagePort:             s,
		cryptoPort:              c,
		router:                  chi.NewRouter(),
		rates:                   newRateGate(),
		proxies:                 newProxyTrust(),
		bodies:                  newBodyGate(),
		appEnv:                  appEnv,
		adminDomain:             adminDomain,
	}

	h.rates.useProxies(h.proxies)
	// The probes are the first thing the router sees, ahead of every middleware: nothing that needs a tenant, a body or a
	// header may stand between a load balancer and its answer.
	h.router.Use(h.probes)
	h.router.Use(h.requestSource)
	// The body limit comes next: nothing, not the tenant lookup and not client authentication, reads a body before it is capped.
	h.bodies.countRefusals(h.rates)
	h.router.Use(h.bodies.middleware)
	h.router.Use(h.cspMiddleware)
	h.router.Use(h.tenantMiddleware)
	h.router.Use(h.secureTransport)
	h.router.Handle(assets.Prefix+"*", assets.Handler())
	h.registerRoutes()
	return h
}

func (h *HttpAdapter) Router() http.Handler {
	return h.router
}

func (h *HttpAdapter) registerRoutes() {
	// 1. Instantiate the Centralized Middleware Provider
	mw := NewMiddlewareProvider(h.storagePort, h.cryptoPort).WithRateGate(h.rates)

	// 2. Instantiate the minimalist, zero-business-logic handlers
	wellKnownHandler := NewWellKnownHandler(h.authUseCase, h.appEnv)
	loginHandler := NewLoginHandler(h.authUseCase, h.federatedUseCase, h.ssoUseCase, h.localAuthUseCase).WithRateGate(h.rates)
	logoutHandler := NewLogoutHandler(h.authUseCase, h.ssoUseCase)
	signupHandler := NewSignupHandler(h.userRegistrationUseCase, h.ssoUseCase).WithRateGate(h.rates)
	profileHandler := NewProfileHandler(h.ssoUseCase, h.userProfileUseCase).WithRateGate(h.rates)
	authorizeHandler := NewAuthorizeHandler(h.authUseCase, h.ssoUseCase).WithRateGate(h.rates)
	callbackHandler := NewCallbackHandler(h.federatedUseCase, h.authUseCase, h.ssoUseCase)
	userInfoHandler := NewUserInfoHandler(h.authUseCase).WithRateGate(h.rates)
	registrationHandler := NewRegistrationHandler(h.authUseCase).WithRateGate(h.rates)
	adminHandler := NewAdminHandler(h)

	// Handlers that will be wired directly inside our protected client sub-router
	tokenHandler := NewTokenHandler(h.authUseCase, h.cryptoPort, h.storagePort)
	introspectionHandler := NewIntrospectionHandler(h.authUseCase).WithRateGate(h.rates)
	revocationHandler := NewRevocationHandler(h.authUseCase).WithRateGate(h.rates)
	parHandler := NewPARHandler(h.authUseCase)

	// 3. Mount standard public browser-facing routes and discovery endpoints
	wellKnownHandler.Routes(h.router)
	loginHandler.Routes(h.router)
	logoutHandler.Routes(h.router)
	signupHandler.Routes(h.router)
	profileHandler.Routes(h.router)
	authorizeHandler.Routes(h.router)
	callbackHandler.Routes(h.router)
	userInfoHandler.Routes(h.router)
	registrationHandler.Routes(h.router)
	adminHandler.Routes(h.router)

	// 4. Create an isolated sub-router scope for client-authenticated OAuth2 endpoints
	h.router.Group(func(r chi.Router) {
		// Enforce the strict client credentials middleware boundary across this entire group
		r.Use(mw.ClientAuthMiddleware)

		// Overwrite or directly append endpoints that require client context
		tokenHandler.Routes(r)         // Handles POST /oauth/token
		introspectionHandler.Routes(r) // Handles POST /oauth/introspect
		revocationHandler.Routes(r)    // Handles POST /oauth/revoke
		parHandler.Routes(r)           // Handles POST /oauth/par
	})
}

// probes answers /healthz and /readyz and lets every other request through.
func (h *HttpAdapter) probes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isProbe(r.URL.Path) {
			h.serveProbe(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *HttpAdapter) tenantMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		// Static files belong to no tenant. Everything else, the userinfo endpoint included, is served at the domain of a
		// tenant and is checked against that tenant: the access token it is given must be one this tenant issued.
		if strings.HasPrefix(path, assets.Prefix) {
			next.ServeHTTP(w, r)
			return
		}
		tenant, ok := h.tenantOfRequest(w, r)
		if !ok {
			return
		}
		ctx := context.WithValue(r.Context(), TenantContextKey, tenant)
		ctx = context.WithValue(ctx, TenantIDContextKey, tenant.ID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// respondTenantInactive answers every request to a deactivated tenant: a plain page for browsers and a small JSON
// error for API clients. Nothing about the tenant is revealed beyond the fact that it is switched off.
func (h *HttpAdapter) respondTenantInactive(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.renderError(w, r, http.StatusForbidden, "This service is not available right now.")
		return
	}
	h.respondJSON(w, http.StatusForbidden, map[string]string{"error": "access_denied", "error_description": port.ErrTenantInactive.Error()})
}

func (h *HttpAdapter) resolveTenant(ctx context.Context, host string) (*model.Tenant, error) {
	return h.tenantUseCase.ResolveTenantContext(ctx, host)
}

func (h *HttpAdapter) cspMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		nonce := base64.StdEncoding.EncodeToString(nonceBytes)

		csp := buildCSP(nonce, r.URL.Path)
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		h.strictTransport(w)

		ctx := templ.WithNonce(r.Context(), nonce)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *HttpAdapter) respondJSON(w http.ResponseWriter, status int, payload any) {
	if status >= 400 {
		slog.Error("JSON API error response", "status", status, "payload", payload)
	}
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// buildCSP returns the Content-Security-Policy for a request path. Every script and stylesheet is served from this
// origin (see the assets package), so no third-party host is trusted. Scripts additionally need the per-request
// nonce, and neither eval nor inline styles are allowed.
func buildCSP(nonce, path string) string {
	directives := []string{
		"default-src 'self'",
		"script-src 'self' 'nonce-" + nonce + "'",
		"style-src 'self'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
	}

	switch path {
	case port.RouteLogout, port.RouteWebLogout:
		// Front-channel logout embeds the logout endpoints of every client application in hidden iframes.
		directives = append(directives, "frame-src https: http:", "frame-ancestors 'none'")
	case port.RouteAdmin + port.RouteAdminLogout:
		// The admin console's own front-channel logout endpoint is framed by the identity provider's logout page,
		// which may be served from another origin. It only clears a cookie, so framing it is harmless.
	default:
		directives = append(directives, "frame-ancestors 'none'")
	}

	return strings.Join(directives, "; ")
}
