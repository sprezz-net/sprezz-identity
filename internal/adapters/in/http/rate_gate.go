package http

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/public"
)

// messageTooManyAttempts is what a person is told on a page. It is the same for every limit and says nothing about
// accounts, so a refusal cannot be used to learn anything.
const messageTooManyAttempts = "Too many attempts. Please wait a moment and try again."

// rateGate is where the HTTP adapter asks the rate limiter. It is shared by pointer between the handlers, which are
// built before the limiter is wired in, and until then (and in tests that do not care) it allows everything.
type rateGate struct {
	limiter port.RateLimiter
	policy  port.RateLimitPolicy
	// proxies says whose word about the address of a client is believed. It is the one of the adapter, shared.
	proxies *proxyTrust
	// audit is where refusals are published as events. Without one they are only logged.
	audit port.Event
	// admin finds the administrative tenant, whose trail takes the events that belong to no tenant.
	admin *adminTenantSource
}

func newRateGate() *rateGate { return &rateGate{proxies: newProxyTrust()} }

// useProxies makes the gate read the trusted proxies of the adapter, so that they are set in one place.
func (g *rateGate) useProxies(p *proxyTrust) { g.proxies = p }

// configure switches the gate on with a limiter and a policy. Call it before the server takes requests.
func (g *rateGate) configure(limiter port.RateLimiter, policy port.RateLimitPolicy) {
	g.limiter, g.policy = limiter, policy
}

// rules is the policy in force: the zero policy, which limits nothing, when there is no gate.
func (g *rateGate) rules() port.RateLimitPolicy {
	if g == nil {
		return port.RateLimitPolicy{}
	}
	return g.policy
}

func (g *rateGate) active() bool {
	return g != nil && g.limiter != nil && g.policy.Enabled
}

// address is who the request came from, as far as the limits are concerned.
func (g *rateGate) address(r *http.Request) string {
	if g == nil {
		return r.RemoteAddr
	}
	return g.proxies.clientAddress(r)
}

// count spends one event of the rule for the key. It reports whether the request may go on, and when it may be tried
// again if not. A limiter that fails is not allowed to lock everybody out: the error is logged and the request goes on.
func (g *rateGate) count(ctx context.Context, name, key string, rule port.RateRule) (bool, time.Duration) {
	if !g.active() {
		return true, 0
	}
	return g.decide(ctx, name, func() (port.RateDecision, error) { return g.limiter.Allow(ctx, key, rule) })
}

// within asks whether the rule would allow one more, without spending anything. It is for limits on failures, which
// are asked before the work and spent after a failure.
func (g *rateGate) within(ctx context.Context, name, key string, rule port.RateRule) (bool, time.Duration) {
	if !g.active() {
		return true, 0
	}
	return g.decide(ctx, name, func() (port.RateDecision, error) { return g.limiter.Check(ctx, key, rule) })
}

func (g *rateGate) decide(ctx context.Context, name string, ask func() (port.RateDecision, error)) (bool, time.Duration) {
	return g.decideFor(ctx, name, "", ask)
}

// decideFor is decide for a limit that counts a client, which the event then names (clientID is empty for the others).
func (g *rateGate) decideFor(ctx context.Context, name, clientID string, ask func() (port.RateDecision, error)) (bool, time.Duration) {
	d, err := ask()
	if err != nil {
		slog.Error("rate limiter failed, request let through", "limit", name, "error", err)
		return true, 0
	}
	if !d.Allowed {
		if clientID == "" {
			g.refused(ctx, name, d.RetryAfter)
		} else {
			g.refusedClient(ctx, name, clientID, d.RetryAfter)
		}
	}
	return d.Allowed, d.RetryAfter
}

// refusedClient is refused for a limit that counts a client: the same event, and it names the client, because for these limits
// that is who went over it (the key is not recorded, it is not needed).
func (g *rateGate) refusedClient(ctx context.Context, name, clientID string, wait time.Duration) {
	if g.audit == nil {
		slog.Warn("rate limit reached", "limit", name, "client_id", clientID)
		return
	}
	g.publish(ctx, port.AuditEvent{
		Type:     model.RateLimitExceededEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorClient, ID: clientID},
		ClientID: clientID,
		Reason:   "rate_limit",
		Details:  map[string]string{"limit": name, "retry_after_seconds": retryAfterHeader(wait)},
	})
}

// refused publishes a RateLimitExceededEvent. The key of the limit is not recorded: it holds the address and often the
// name of the client or account, and the address is already in the source of the event.
func (g *rateGate) refused(ctx context.Context, name string, wait time.Duration) {
	if g.audit == nil {
		slog.Warn("rate limit reached", "limit", name)
		return
	}
	event := port.AuditEvent{
		Type:     model.RateLimitExceededEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:   "rate_limit",
		Details:  map[string]string{"limit": name, "retry_after_seconds": retryAfterHeader(wait)},
	}
	g.publish(ctx, event)
}

// publish adds the tenant of the request, when it has one, and publishes the event. It does nothing without a sink.
func (g *rateGate) publish(ctx context.Context, event port.AuditEvent) {
	if g == nil || g.audit == nil {
		return
	}
	if tenant, ok := TenantFromContext(ctx); ok && tenant != nil {
		event.TenantID, event.TenantDomain = tenant.ID, tenant.Domain
	}
	port.PublishAudit(ctx, g.audit, event)
}

// retryAfterHeader is the whole seconds to wait, at least one.
func retryAfterHeader(wait time.Duration) string {
	return strconv.Itoa(max(1, int(math.Ceil(wait.Seconds()))))
}

// keyOf joins the parts of a limiter key. The parts come from the network, so they are lower-cased and cut to a length
// that keeps a hostile value from becoming a large key.
func keyOf(parts ...string) string {
	const maxPart = 128
	cleaned := make([]string, len(parts))
	for i, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if len(p) > maxPart {
			p = p[:maxPart]
		}
		cleaned[i] = p
	}
	return strings.Join(cleaned, "|")
}

// refuseJSON answers an API client that went over a limit.
func refuseJSON(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", retryAfterHeader(wait))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":"too_many_requests","error_description":"too many requests, retry later"}`))
}

// refusePage answers a browser navigation that went over a limit.
func refusePage(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	w.Header().Set("Retry-After", retryAfterHeader(wait))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusTooManyRequests)
	_ = public.Error(messageTooManyAttempts).Render(r.Context(), w)
}

// limitJSON counts every request to an API endpoint by address, and refuses past the rule with a 429.
func (g *rateGate) limitJSON(name string, pick func(port.RateLimitPolicy) port.RateRule) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ok, wait := g.count(r.Context(), name, keyOf(name, g.address(r)), pick(g.rules())); !ok {
				refuseJSON(w, wait)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// limitJSONPerTenant is limitJSON for an endpoint that answers for a tenant: the address is counted once for each tenant it asks, so
// a client that reads the userinfo of several tenants does not spend the budget of one of them on the others.
func (g *rateGate) limitJSONPerTenant(name string, pick func(port.RateLimitPolicy) port.RateRule) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyOf(name, TenantIDFromContext(r.Context()).String(), g.address(r))
			if ok, wait := g.count(r.Context(), name, key, pick(g.rules())); !ok {
				refuseJSON(w, wait)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// limitClient counts every call of an authenticated client to an endpoint, by tenant and client, and refuses past the rule with a
// 429. It runs after the client was authenticated, so what it counts is a client that proved who it is: the key cannot be made up
// by somebody else, and a resource server behind a gateway is not counted with everything else behind the same address. A request
// that reaches it without a client (which the perimeter does not let through) is counted by its address, so it is never free.
func (g *rateGate) limitClient(name string, pick func(port.RateLimitPolicy) port.RateRule) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !g.active() {
				next.ServeHTTP(w, r)
				return
			}
			clientID, _ := ClientIDFromContext(r.Context())
			key := keyOf(name, g.address(r))
			if clientID != "" {
				key = keyOf(name, TenantIDFromContext(r.Context()).String(), clientID)
			}
			ok, wait := g.decideFor(r.Context(), name, clientID, func() (port.RateDecision, error) {
				return g.limiter.Allow(r.Context(), key, pick(g.rules()))
			})
			if !ok {
				refuseJSON(w, wait)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// limitSessionStart counts the requests that would make the server store a browser session: those that bring no
// session cookie, each of which starts a pending session of its own. A request with a cookie reuses its session, so it
// is not counted, and a person clicking around is never held up by this.
func (g *rateGate) limitSessionStart(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(requestCookies(r)) == 0 {
			const name = "session_start"
			if ok, wait := g.count(r.Context(), name, keyOf(name, g.address(r)), g.rules().SessionStart); !ok {
				refusePage(w, r, wait)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// sessionStartGuard is a chi middleware that applies limitSessionStart.
func (g *rateGate) sessionStartGuard() func(http.Handler) http.Handler {
	return g.limitSessionStart
}

// busyRetryAfter is what a client is told to wait when the server has no capacity to hash a password right now.
const busyRetryAfter = 2 * time.Second

// messageBusy is what a person is told on a page when the server is busy. It says nothing about the credentials.
const messageBusy = "The service is busy right now. Please try again in a moment."

// refuseBusyJSON answers an API client when the server cannot take the work: 503, so a client does not take it for a
// wrong secret and does not count it as a failed authentication.
func refuseBusyJSON(w http.ResponseWriter) {
	w.Header().Set("Retry-After", retryAfterHeader(busyRetryAfter))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"error":"temporarily_unavailable","error_description":"the server is busy, retry later"}`))
}
