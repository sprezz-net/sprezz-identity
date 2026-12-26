package http

import (
	"net/http"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/public"

	"github.com/go-chi/chi/v5"
)

type LogoutHandler struct {
	authUseCase port.AuthUseCase
	ssoUseCase  port.SSOSessionUseCase
}

func NewLogoutHandler(auc port.AuthUseCase, suc port.SSOSessionUseCase) *LogoutHandler {
	return &LogoutHandler{
		authUseCase: auc,
		ssoUseCase:  suc,
	}
}

// Routes mounts the end-session endpoint on GET and POST, which an OP must both accept (RP-Initiated Logout 1.0,
// section 2). It is not behind rejectCrossSite: an RP may post to it from its own site. What stops another site from
// signing a user out is the question it asks (see confirmedByUser).
func (h *LogoutHandler) Routes(r chi.Router) {
	for _, path := range []string{port.RouteLogout, port.RouteWebLogout} {
		r.Get(path, h.HandleLogoutRequest)
		r.Post(path, h.HandleLogoutRequest)
	}
}

// logoutFields are the parameters of an end-session request that survive the confirmation page.
var logoutFields = []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state"}

// confirmedByUser is whether the End-User has already said yes, so that nobody has to be asked. That is the case for the
// answer given on our own confirmation page, and for a link on one of our own pages (the profile). A request that a page
// of another site made the browser send is never confirmed, however it is written, and neither is one that does not say
// where it came from.
func confirmedByUser(r *http.Request) bool {
	if !isSameOriginRequest(r) {
		return false
	}
	return r.Method == http.MethodGet || r.PostFormValue("confirm") == "yes"
}

// renderLogoutConfirmation asks the End-User whether to sign out, and carries the request over to the answer.
func renderLogoutConfirmation(w http.ResponseWriter, r *http.Request) {
	fields := make([]public.LogoutField, 0, len(logoutFields))
	for _, name := range logoutFields {
		if value := r.FormValue(name); value != "" {
			fields = append(fields, public.LogoutField{Name: name, Value: value})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusOK)
	_ = public.LogoutConfirm(r.URL.Path, fields).Render(r.Context(), w)
}

func (h *LogoutHandler) HandleLogoutRequest(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())

	// 1. Find the live session of this request: custom partitions (e.g. sprezz_admin) first, then the default one.
	// The cookie that carried it is the one to evict.
	var activeSession *model.SSOSession
	var targetCookieToEvict string
	var targetCookieIsSecure bool
	if found := anyPartitionSession(r, h.ssoUseCase, tenantUUID); found != nil {
		activeSession = found.session
		targetCookieToEvict = found.cookie.Name
		targetCookieIsSecure = found.cookie.Secure
	}

	// 4. Map transport data parameters into the Port Command envelope object
	cmd := port.LogoutRequestCommand{
		TenantID:              tenantUUID,
		ActiveSession:         activeSession,
		IDTokenHint:           r.FormValue("id_token_hint"),
		ClientID:              r.FormValue("client_id"),
		PostLogoutRedirectURI: r.FormValue("post_logout_redirect_uri"),
		State:                 r.FormValue("state"),
		RequestHost:           r.Host,
		Confirmed:             confirmedByUser(r),
	}

	// 5. Fire use-case execution to mark this specific discovered session tracking ID as revoked server-side
	result, err := h.authUseCase.ProcessLogoutRequest(r.Context(), cmd)
	if err != nil {
		w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
		w.WriteHeader(http.StatusBadRequest)
		_ = public.Error(err.Error()).Render(r.Context(), w)
		return
	}

	if result.ConfirmationRequired {
		renderLogoutConfirmation(w, r)
		return
	}

	// 6. SURGICAL CONTEXT-TARGETED COOKIE EVICTION
	// We clear out the active session cookie calculated by the core domain if ProcessLogoutRequest dictates it,
	// OR we explicitly evict the target cookie identified during our prioritized scanning passes.
	cookieNameToKill := result.CookieName
	cookieIsSecure := result.CookieSecure
	if cookieNameToKill == "" {
		cookieNameToKill = targetCookieToEvict
		cookieIsSecure = targetCookieIsSecure
	}

	if cookieNameToKill != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     cookieNameToKill,
			Value:    "",
			Path:     "/",
			MaxAge:   -1, // Forces immediate native browser-level erasure of only this specific target cookie
			HttpOnly: true,
			Secure:   cookieIsSecure,
			SameSite: http.SameSiteLaxMode,
		})
	}

	if result.PostLogoutRedirectURI == "" {
		result.PostLogoutRedirectURI = port.RouteWebLogin // Fallback to the login wall if no explicit redirect is provided
	}

	// 7. Spec Compliance Section 7.1: Handle front-channel iframe web cleanups if apps are bound. The answer to the
	// confirmation form is a POST, and a browser applies form-action to the redirect that follows a form, which would
	// refuse a destination on another site: that answer is the page that navigates by script, with or without frames.
	if len(result.FrontChannelLogoutURIs) > 0 || r.Method == http.MethodPost {
		w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
		w.WriteHeader(http.StatusOK)

		component := public.Logout(result.FrontChannelLogoutURIs, result.PostLogoutRedirectURI)
		_ = component.Render(r.Context(), w)
		return
	}

	// 8. Hard immutable destination override straight back to the securely resolved endpoint
	http.Redirect(w, r, result.PostLogoutRedirectURI, http.StatusFound)
}
