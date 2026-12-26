package http

import (
	"encoding/json"
	"net/http"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/go-chi/chi/v5"
)

type PARHandler struct {
	authUseCase port.AuthUseCase
}

func NewPARHandler(auc port.AuthUseCase) *PARHandler {
	return &PARHandler{
		authUseCase: auc,
	}
}

func (h *PARHandler) Routes(r chi.Router) {
	r.Post(port.RoutePAR, h.HandlePARRequest)
}

func (h *PARHandler) HandlePARRequest(w http.ResponseWriter, r *http.Request) {
	// 1. Enforce strict Content-Type compliance per RFC 9126 Section 2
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

	var requestedScopes []string
	if scopeParam := r.Form.Get("scope"); scopeParam != "" {
		requestedScopes = strings.Split(scopeParam, " ")
	}

	// The method is passed on exactly as sent. RFC 7636 makes "plain" the default when it is left out, so filling in S256
	// here would treat a client that meant plain as one that meant S256; the use case refuses a missing method instead.
	challengeMethod := r.Form.Get("code_challenge_method")

	cmd := port.PushedAuthCommand{
		TenantID:              tenantUUID,
		ClientID:              clientID,
		IsClientAuthenticated: isClientAuthenticated,
		RedirectURI:           r.Form.Get("redirect_uri"),
		CodeChallenge:         r.Form.Get("code_challenge"),
		ChallengeMethod:       challengeMethod,
		Scopes:                requestedScopes,
		State:                 r.Form.Get("state"),
		Nonce:                 r.Form.Get("nonce"),
		IDPHint:               r.Form.Get("idp_hint"),
		ACRValues:             r.Form.Get("acr_values"),
	}

	response, err := h.authUseCase.ProcessPushedAuthorization(r.Context(), cmd)
	if err != nil {
		h.writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(response)
}

func (h *PARHandler) writeJSONError(w http.ResponseWriter, statusCode int, errCode, description string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}
