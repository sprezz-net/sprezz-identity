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
}

func NewIntrospectionHandler(auc port.AuthUseCase) *IntrospectionHandler {
	return &IntrospectionHandler{
		authUseCase: auc,
	}
}

func (h *IntrospectionHandler) Routes(r chi.Router) {
	r.Post(port.RouteIntrospect, h.HandleIntrospectionRequest)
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

	// 3. Map pure primitive fields directly into the Port Command envelope object
	cmd := port.IntrospectTokenCommand{
		TenantID:              tenantUUID,
		ClientID:              clientID,
		IsClientAuthenticated: isClientAuthenticated,
		TargetTokenString:     r.Form.Get("token"),
	}

	// 4. Pure Delegation: Fire use case execution across the driving perimeter
	response, err := h.authUseCase.ProcessTokenIntrospection(r.Context(), cmd)
	if errors.Is(err, port.ErrTemporarilyUnavailable) {
		// The server could not tell whether the token is active. That is not an answer: a resource server that was told
		// "inactive" would end a good session, and one that was told "active" would let a revoked token through.
		slog.Error("token introspection failed", "err", err)
		w.Header().Set("Cache-Control", "no-store")
		h.writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the server could not introspect the token, retry later")
		return
	}
	if err != nil {
		// RFC 7662: If the token is invalid, expired, or revoked, return active: false with a 200 OK
		w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(model.IntrospectionResponse{Active: false})
		return
	}

	// 5. Success Output Generation
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

func (h *IntrospectionHandler) writeJSONError(w http.ResponseWriter, statusCode int, errCode, description string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}
