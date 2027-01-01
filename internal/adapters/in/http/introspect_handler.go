package http

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/go-chi/chi/v5"
)

type IntrospectionHandler struct {
	authUseCase port.AuthUseCase
	rates       *rateGate
}

func NewIntrospectionHandler(auc port.AuthUseCase) *IntrospectionHandler {
	return &IntrospectionHandler{
		authUseCase: auc,
	}
}

// WithRateGate gives the handler the limiter that bounds how often a client may introspect.
func (h *IntrospectionHandler) WithRateGate(g *rateGate) *IntrospectionHandler {
	h.rates = g
	return h
}

// Routes mounts the endpoint. It is counted per client and after the client was authenticated, because an introspection costs reads
// of the storage whoever asks, and a busy resource server is one client behind one gateway.
func (h *IntrospectionHandler) Routes(r chi.Router) {
	r.With(h.rates.limitClient("introspect", func(p port.RateLimitPolicy) port.RateRule { return p.Introspect })).
		Post(port.RouteIntrospect, h.HandleIntrospectionRequest)
}

func (h *IntrospectionHandler) HandleIntrospectionRequest(w http.ResponseWriter, r *http.Request) {
	// 1. Enforce strict Content-Type compliance per RFC 7662 Section 2.1
	contentType := r.Header.Get(model.HeaderContentType)
	if !strings.HasPrefix(contentType, model.ContentTypeFormUrlEncoded) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid_request", "content-type must be "+model.ContentTypeFormUrlEncoded)
		return
	}

	if err := r.ParseForm(); err != nil {
		if isBodyTooLarge(err) {
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, "invalid_request", messageBodyTooLarge)
			return
		}
		h.writeJSONError(w, http.StatusBadRequest, "invalid_request", "malformed form parameters")
		return
	}

	// 2. Recover pre-validated perimeter parameters from ClientAuthMiddleware context
	ctx := r.Context()
	tenantUUID := TenantIDFromContext(ctx)
	clientID, _ := ClientIDFromContext(ctx)
	isClientAuthenticated := IsClientAuthenticatedFromContext(ctx)
	var authMethod string
	if profile, ok := ProfileFromContext(ctx); ok {
		authMethod = string(profile.TokenEndpointAuthMethod)
	}

	// 3. Map pure primitive fields directly into the Port Command envelope object
	cmd := port.IntrospectTokenCommand{
		TenantID:              tenantUUID,
		ClientID:              clientID,
		IsClientAuthenticated: isClientAuthenticated,
		ClientAuthMethod:      authMethod,
		TargetTokenString:     r.Form.Get("token"),
	}

	// 4. Pure Delegation: Fire use case execution across the driving perimeter
	response, err := h.authUseCase.ProcessTokenIntrospection(r.Context(), cmd)
	if err != nil {
		h.writeFailure(w, err)
		return
	}

	// 5. Success Output Generation
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// writeFailure answers a request that the use case did not answer. An inactive token is an answer and is never an error, so what
// comes here is a caller that may not ask (401 with the challenge, RFC 7662 section 2.3 and RFC 6749 section 5.2), a request that
// is malformed (400), or a server that could not tell. The last is also what an error that nobody expected is taken for: a
// resource server that was told "inactive" would end a good session, and one that was told "active" would let a revoked token
// through.
func (h *IntrospectionHandler) writeFailure(w http.ResponseWriter, err error) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case errors.Is(err, port.ErrInvalidClient), errors.Is(err, port.ErrClientNotAuthentic):
		w.Header().Set("WWW-Authenticate", clientAuthChallenge)
		h.writeJSONError(w, http.StatusUnauthorized, "invalid_client", clientAuthFailed)
	case errors.Is(err, port.ErrInvalidRequest):
		h.writeJSONError(w, http.StatusBadRequest, "invalid_request", "missing mandatory token parameter")
	default:
		slog.Error("token introspection failed", "err", err)
		h.writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the server could not introspect the token, retry later")
	}
}

func (h *IntrospectionHandler) writeJSONError(w http.ResponseWriter, statusCode int, errCode, description string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}
