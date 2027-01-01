package http

import (
	"log/slog"
	"net/http"
	"net/url"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/views/public"
)

// messageCrossSite is what a person is told when a form was posted from another site. It names no header and no rule.
const messageCrossSite = "This request did not come from this site and was not carried out."

// isCrossSiteStateChange reports whether a state-changing request is not known to come from a page of this site. It is
// strict: a request that says nothing about where it came from is refused, and so is one that says "none" (typed in
// the address bar), which a form post never is. Only a browser reaches the pages it guards, and every browser that
// matters sends Sec-Fetch-Site or Origin on a state change. A client that is not a browser belongs on an API.
func isCrossSiteStateChange(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return !isSameOriginRequest(r)
}

// isSameOriginRequest reports whether the browser says that a page of this site made the request. Unlike
// isCrossSiteStateChange it is strict: a request that says nothing about where it came from is not taken for one of
// ours. It is for deciding whether something may be done without asking, never for refusing.
func isSameOriginRequest(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Host != "" && parsed.Host == r.Host
}

// rejectCrossSite refuses a state-changing request that another site made the browser send: a form posted from a page
// of someone else. It guards the routes that only this site's own pages use (sign in, sign up, the profile). The OAuth
// endpoints are not behind it, since other sites call them by design, and the end-session endpoint is not either, since
// an RP may send it a POST; that one asks the End-User instead.
func rejectCrossSite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isCrossSiteStateChange(r) {
			slog.Warn("request refused: cross-site state change", "path", r.URL.Path, "method", r.Method)
			refusalGateFrom(r.Context()).auditCrossSite(r)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
			w.WriteHeader(http.StatusForbidden)
			_ = public.Error(messageCrossSite).Render(r.Context(), w)
			return
		}
		next.ServeHTTP(w, r)
	})
}
