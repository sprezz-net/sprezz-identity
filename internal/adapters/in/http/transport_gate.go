package http

import (
	"log/slog"
	"net/http"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/views/public"
)

// messagePlainHTTP is what is said to a client that used plain http for something that is not a read.
const messagePlainHTTP = "This service is only available over https."

// forwardedProto is the scheme the client used, as a trusted reverse proxy reports it. The proxy ends TLS and talks plain
// http to this server, so the connection itself says nothing about what the browser used.
const forwardedProto = model.HeaderXForwardedProto

// WithTransportSecurity sets the Strict-Transport-Security header that is sent outside the local profile. An empty value
// sends none. Call it before Router is used.
func (h *HttpAdapter) WithTransportSecurity(hsts string) *HttpAdapter {
	h.hsts = hsts
	return h
}

// strictTransport tells browsers to use https only for this host. A browser ignores the header on a plain http response,
// so it can be sent without knowing which scheme the request used. The local profile has no TLS, and a browser that took
// the rule for localhost would refuse the next plain http request there.
func (h *HttpAdapter) strictTransport(w http.ResponseWriter) {
	if h.hsts != "" && h.appEnv != "local" {
		w.Header().Set("Strict-Transport-Security", h.hsts)
	}
}

// secureTransport sees to it that what is served to a tenant is served over https.
//
// This server never speaks TLS itself: a reverse proxy does, and passes the request on as plain http with the scheme the
// browser used in X-Forwarded-Proto. That header is written by whoever sends the request, so it is read only when the
// connection comes from a trusted proxy (WithTrustedProxies), and only its last entry is read, the one the proxy nearest
// to this server added. Without a trusted proxy the scheme cannot be known and nothing happens here.
//
// A request that the proxy says came in over plain http outside the local profile is a proxy that is not redirecting,
// which is a mistake of the setup, and this is the backstop:
//
//   - GET and HEAD are redirected to the same path and query on https (308). The target is built from the domain of the
//     tenant that was found, never from the Host header of the request, so it cannot lead anywhere else.
//   - Anything else is refused (403), because a form or a token request sent over plain http has already exposed what it
//     carried, and repeating it over https from a redirect would hide that.
func (h *HttpAdapter) secureTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, ok := TenantFromContext(r.Context())
		if !ok || h.appEnv == "local" || !h.proxies.trusts(r) || reportedScheme(r) != model.SchemeHttp {
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			target := model.SchemeHttps + "://" + tenant.Domain + r.URL.RequestURI()
			slog.Warn("plain http request redirected to https: the reverse proxy should do this", "path", r.URL.Path)
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}

		slog.Warn("plain http request refused: the reverse proxy should not pass it on", "method", r.Method, "path", r.URL.Path)
		if wantsJSONPath(r) {
			h.respondJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_request", "error_description": messagePlainHTTP})
			return
		}
		w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
		w.WriteHeader(http.StatusForbidden)
		_ = public.Error(messagePlainHTTP).Render(r.Context(), w)
	})
}

// reportedScheme is the scheme in the last entry of X-Forwarded-Proto, lower-cased, or an empty string when there is none.
// Several proxies in a row each add an entry, and the last is the one of the proxy that talks to this server.
func reportedScheme(r *http.Request) string {
	entries := strings.Split(strings.Join(r.Header.Values(forwardedProto), ","), ",")
	return strings.ToLower(strings.TrimSpace(entries[len(entries)-1]))
}
