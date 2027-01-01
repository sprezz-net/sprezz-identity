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

type RevocationHandler struct {
	authUseCase port.AuthUseCase
	rates       *rateGate
}

func NewRevocationHandler(auc port.AuthUseCase) *RevocationHandler {
	return &RevocationHandler{
		authUseCase: auc,
	}
}

// WithRateGate gives the handler the limiter that bounds how often a client may revoke.
func (h *RevocationHandler) WithRateGate(g *rateGate) *RevocationHandler {
	h.rates = g
	return h
}

// Routes mounts the endpoint, counted per client and after the client was authenticated.
func (h *RevocationHandler) Routes(r chi.Router) {
	r.With(h.rates.limitClient("revoke", func(p port.RateLimitPolicy) port.RateRule { return p.Revoke })).
		Post(port.RouteRevoke, h.HandleRevocationRequest)
}

func (h *RevocationHandler) HandleRevocationRequest(w http.ResponseWriter, r *http.Request) {
	// 1. Enforce strict RFC 7009 Section 2.1 Content-Type compliance
	contentType := r.Header.Get(model.HeaderContentType)
	if !strings.HasPrefix(contentType, model.ContentTypeFormUrlEncoded) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid_request", "content-type must be application/x-www-form-urlencoded")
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

	// 2. Recover pre-validated parameters straight from the ClientAuthMiddleware context thread pool
	ctx := r.Context()
	tenantUUID := TenantIDFromContext(ctx)
	clientID, _ := ClientIDFromContext(ctx)
	isClientAuthenticated := IsClientAuthenticatedFromContext(ctx)

	// 3. Map parameters cleanly to the Port Command envelope object
	cmd := port.RevokeTokenCommand{
		TenantID:              tenantUUID,
		ClientID:              clientID,
		IsClientAuthenticated: isClientAuthenticated,
		TokenString:           r.Form.Get("token"),
	}

	// 4. Pure Delegation: Fire the use case through the driving port perimeter
	err := h.authUseCase.ProcessTokenRevocation(r.Context(), cmd)
	switch {
	case err == nil:
	case errors.Is(err, port.ErrInvalidClient):
		// RFC 7009 section 2.2.1: a token that was issued to another client is the one refusal. It says so in the words of
		// the protocol and nothing more, so the answer does not tell what the token is.
		h.writeJSONError(w, http.StatusBadRequest, "invalid_client", "the token was not issued to this client")
		return
	case errors.Is(err, port.ErrInvalidRequest):
		h.writeJSONError(w, http.StatusBadRequest, "invalid_request", "missing mandatory token parameter")
		return
	default:
		// A fault of the server is not the fault of the client, and what it says is not for the client to read.
		slog.Error("token revocation failed", "err", err)
		h.writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the server could not revoke the token, retry later")
		return
	}

	// 5. Success Output Generation (RFC 7009 Section 2.2: Return 200 OK empty response body)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
}

func (h *RevocationHandler) writeJSONError(w http.ResponseWriter, statusCode int, errCode, description string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}
