package http

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// adminTenantRetry is how long a failed lookup of the administrative tenant is not tried again. A refused request must
// never become a database lookup: whoever sends them at will would be asking the database at will.
const adminTenantRetry = time.Minute

// adminTenantSource finds the administrative tenant once, and remembers it. It is where the events go that belong to no
// tenant: a request for a host that is nobody's, or one the gate refused before any tenant was looked up. Those are about
// the server as a whole, and the administrative trail is the one its administrators read.
type adminTenantSource struct {
	mu      sync.Mutex
	domain  string
	storage port.Storage
	clock   func() time.Time
	tenant  *model.Tenant
	retryAt time.Time
}

func (a *adminTenantSource) get(ctx context.Context) *model.Tenant {
	if a == nil || a.storage == nil || a.domain == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tenant != nil {
		return a.tenant
	}
	if now := a.clock(); now.Before(a.retryAt) {
		return nil
	}
	tenant, err := a.storage.ResolveTenantByDomain(ctx, a.domain)
	if err != nil || tenant == nil {
		a.retryAt = a.clock().Add(adminTenantRetry)
		slog.Warn("audit: the administrative tenant could not be found, so events of the server are only logged", "retry_in", adminTenantRetry)
		return nil
	}
	a.tenant = tenant
	return tenant
}

// publishForServer publishes an event that belongs to no tenant, in the trail of the administrative tenant. When that
// tenant cannot be found the event goes out without one: the log has it, and the table, which needs a tenant, does not.
func (g *rateGate) publishForServer(ctx context.Context, event port.AuditEvent) {
	if g == nil || g.audit == nil {
		return
	}
	if admin := g.admin.get(ctx); admin != nil {
		event.TenantID, event.TenantDomain = admin.ID, admin.Domain
	}
	port.PublishAudit(ctx, g.audit, event)
}

// auditUnknownHost publishes a request for a host that is not a tenant. The host is what the client sent, so it is cleaned
// and cut like anything else from the network.
func (h *HttpAdapter) auditUnknownHost(r *http.Request, reason string) {
	h.rates.publishForServer(r.Context(), port.AuditEvent{
		Type:     model.UnknownHostRefusedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:   reason,
		Details:  map[string]string{"host": shortened(r.Host), "path": r.URL.Path},
	})
}

// auditOversized publishes a request that the body gate refused, before anything was read of it. No tenant is known: the
// gate runs ahead of the lookup.
func (g *bodyGate) auditOversized(r *http.Request, class port.BodyClass, status int, reason string) {
	g.rates.publishForServer(r.Context(), port.AuditEvent{
		Type:     model.OversizedRequestRefusedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:   reason,
		Details: map[string]string{
			"path":            r.URL.Path,
			"method":          r.Method,
			"declared_length": strconv.FormatInt(r.ContentLength, 10),
			"limit":           strconv.FormatInt(g.limits.For(class), 10),
			"status":          strconv.Itoa(status),
		},
	})
}

type refusalGateKey struct{}

// withRefusalGate carries the gate on the request, so that a guard that is a plain function (rejectCrossSite, which tests
// and the route walk identify by its address) can still publish what it refuses.
func withRefusalGate(ctx context.Context, g *rateGate) context.Context {
	return context.WithValue(ctx, refusalGateKey{}, g)
}

// refusalGateFrom is the gate of the request, or nil, which every publisher accepts and which publishes nothing.
func refusalGateFrom(ctx context.Context) *rateGate {
	g, _ := ctx.Value(refusalGateKey{}).(*rateGate)
	return g
}

// fetchSites are the values Sec-Fetch-Site may have (Fetch Metadata). Anything else is not recorded as sent.
var fetchSites = map[string]bool{"same-origin": true, "same-site": true, "cross-site": true, "none": true}

// auditCrossSite publishes a state change that did not come from a page of this site. The site that sent it is the useful
// part, so the host of the Origin is kept; its path and query are not, and neither is the Referer.
func (g *rateGate) auditCrossSite(r *http.Request) {
	if g == nil || g.audit == nil {
		return
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if !fetchSites[site] {
		site = "" // a value that is not one of the four was made up: say only that there was none
	}
	details := map[string]string{"path": r.URL.Path, "method": r.Method, "sec_fetch_site": site}
	if host := originHost(r.Header.Get("Origin")); host != "" {
		details["origin_host"] = host
	}
	reason := "no_fetch_metadata"
	switch {
	case site != "":
		reason = "sec_fetch_site_" + strings.ReplaceAll(site, "-", "_")
	case r.Header.Get("Origin") != "":
		reason = "origin_mismatch"
	}
	g.publish(r.Context(), port.AuditEvent{
		Type:     model.CrossSiteRequestRefusedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:   reason,
		Details:  details,
	})
}

// originHost is the host of an Origin header and nothing else. "null" (a sandboxed page) is kept as it is said.
func originHost(origin string) string {
	if origin == "" {
		return ""
	}
	if origin == "null" {
		return origin
	}
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return u.Host
}
