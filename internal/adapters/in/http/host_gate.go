package http

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/public"
)

// messageUnknownHost is what is said about a host that is no tenant. It is the same for a name nobody has, a name that is
// not a host at all, and a request with no host: it echoes nothing of what was sent and names nothing of the server.
const messageUnknownHost = "There is nothing at this address."

// maxLoggedHost bounds how much of a host a log line may carry, so a hostile value cannot fill the log.
const maxLoggedHost = 64

// tenantOfRequest finds the tenant a request is for, from its Host, and answers the request itself when there is none.
// The tenant is the isolation boundary of the whole server, so the host is the one input that is trusted for nothing: it
// is brought to its stored form (case, the dot of an absolute name), has to be a host name at all, and only then is the
// tenant looked up. Whatever is wrong with it, the answer is one and the same.
//
//   - A host that is no tenant, or not a host: 404, a fixed body, counted against the address that sent it.
//   - A tenant an administrator switched off: 403, as before.
//   - A failure to look it up (the database): 503, and nothing about the host is said.
func (h *HttpAdapter) tenantOfRequest(w http.ResponseWriter, r *http.Request) (*model.Tenant, bool) {
	host := model.NormalizeHost(r.Host)
	if model.HostProblem(host) != "" {
		h.refuseUnknownHost(w, r, "the host is not a host name")
		return nil, false
	}

	tenant, err := h.resolveTenant(r.Context(), host)
	switch {
	case err == nil:
		return tenant, true
	case errors.Is(err, port.ErrTenantInactive):
		h.respondTenantInactive(w, r)
	case errors.Is(err, port.ErrTenantNotFound):
		h.refuseUnknownHost(w, r, "no tenant has this domain")
	default:
		slog.Error("tenant lookup failed", "err", err)
		w.Header().Set("Cache-Control", "no-store")
		h.respondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
	}
	return nil, false
}

// refuseUnknownHost answers a request for a host that is no tenant. The reason goes to the log with the host cut short;
// the client is told nothing. Asking for hosts that do not exist is how tenants are guessed, so it is counted per address,
// and past the rule the answer is 429 before the lookup is made.
func (h *HttpAdapter) refuseUnknownHost(w http.ResponseWriter, r *http.Request, reason string) {
	slog.Warn("request refused: unknown host", "reason", reason, "host", shortened(r.Host), "path", r.URL.Path)
	h.auditUnknownHost(r, unknownHostCode(reason))

	const name = "unknown_host"
	if ok, wait := h.rates.count(r.Context(), name, keyOf(name, h.rates.address(r)), h.rates.rules().UnknownHost); !ok {
		if wantsJSONPath(r) {
			refuseJSON(w, wait)
		} else {
			refusePage(w, r, wait)
		}
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	if wantsJSONPath(r) {
		h.respondJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "error_description": messageUnknownHost})
		return
	}
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusNotFound)
	_ = public.Error(messageUnknownHost).Render(r.Context(), w)
}

// wantsJSONPath is whether the path is an API endpoint, which is answered in JSON, as opposed to a page.
func wantsJSONPath(r *http.Request) bool {
	return wantsJSON(port.ClassOfPath(r.URL.Path)) || strings.HasPrefix(r.URL.Path, "/.well-known/") || r.URL.Path == port.RouteUserInfo
}

func shortened(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > maxLoggedHost {
		return s[:maxLoggedHost] + "..."
	}
	return s
}

// unknownHostCode is the reason of a refused host as a code that an alert can match on.
func unknownHostCode(reason string) string {
	if reason == "the host is not a host name" {
		return "not_a_host_name"
	}
	return "no_such_tenant"
}
