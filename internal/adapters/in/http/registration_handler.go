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

type RegistrationHandler struct {
	authUseCase port.AuthUseCase
	rates       *rateGate
}

func NewRegistrationHandler(auc port.AuthUseCase) *RegistrationHandler {
	return &RegistrationHandler{
		authUseCase: auc,
	}
}

// WithRateGate gives the handler the limiter that bounds client registration.
func (h *RegistrationHandler) WithRateGate(g *rateGate) *RegistrationHandler {
	h.rates = g
	return h
}

func (h *RegistrationHandler) Routes(r chi.Router) {
	r.With(h.rates.limitJSON("register", func(p port.RateLimitPolicy) port.RateRule { return p.Register })).Post(port.RouteRegister, h.HandleRegistrationRequest)
}

func (h *RegistrationHandler) HandleRegistrationRequest(w http.ResponseWriter, r *http.Request) {
	// 1. Enforce strict RFC 7591 application/json content-type parameters
	contentType := r.Header.Get(model.HeaderContentType)
	if !strings.HasPrefix(contentType, model.ContentTypeJSON) {
		h.writeJSONError(w, http.StatusBadRequest, "invalid_redirect_uri", "content-type must be application/json")
		return
	}

	var payload model.DynamicRegistrationPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		if isBodyTooLarge(err) {
			// A body with no declared length is cut off while it is read; the gate answers those that declare one.
			h.writeJSONError(w, http.StatusRequestEntityTooLarge, "invalid_request", messageBodyTooLarge)
			return
		}
		h.writeJSONError(w, http.StatusBadRequest, "invalid_client_metadata", "malformed json payload layout")
		return
	}

	tenantUUID := TenantIDFromContext(r.Context())

	// 2. Pure Delegation: Pass execution directly across the use-case boundary
	result, err := h.authUseCase.ProcessDynamicRegistration(r.Context(), tenantUUID, payload)
	if err != nil {
		h.writeRegistrationError(w, err)
		return
	}

	// 3. Spec Compliance: Map out client metadata parameters cleanly (RFC 7591 Section 3.21)
	responseFields := map[string]any{
		"client_id":                  result.Application.ClientID,
		"client_name":                result.Application.ApplicationName,
		"client_id_issued_at":        result.Application.CreatedAt.Unix(),
		"token_endpoint_auth_method": string(payload.TokenEndpointAuthMethod),
	}

	// Confidential clients return their generated credentials; public clients hide them entirely
	if result.PlaintextSecret != "" {
		responseFields["client_secret"] = result.PlaintextSecret
		responseFields["client_secret_expires_at"] = 0 // Credentials do not expire arbitrarily
	}

	// 4. Success Output Generation
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(responseFields)
}

func (h *RegistrationHandler) writeJSONError(w http.ResponseWriter, statusCode int, errCode, description string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}

// registrationError is the answer to a registration that was refused: the error code of RFC 7591 section 3.2.2 and a fixed
// description. What the domain says (which profile or group was not found, which redirect URI was not in the list) is for the
// log and the trail, and not for the client: it names objects of the tenant, and would let a stranger find out which names exist.
type registrationError struct {
	status      int
	code        string
	description string
}

// registrationErrors maps each refusal of the domain to the code that RFC 7591 defines for it. A refusal that is not listed is
// treated as a failure of the server.
var registrationErrors = []struct {
	sentinel error
	answer   registrationError
}{
	{port.ErrDCRRedirectNotAllowed, registrationError{http.StatusBadRequest, "invalid_redirect_uri", "a redirect_uri is not one that this client may register"}},
	{port.ErrDCRStatementRequired, registrationError{http.StatusBadRequest, "invalid_software_statement", "a software statement is required"}},
	{port.ErrDCRStatementInvalid, registrationError{http.StatusBadRequest, "invalid_software_statement", "the software statement is not valid"}},
	{port.ErrDCRDisabled, registrationError{http.StatusForbidden, "access_denied", "dynamic client registration is not available"}},
	{port.ErrDCRAnchorNotConfigured, registrationError{http.StatusForbidden, "access_denied", "dynamic client registration is not available"}},
	{port.ErrDCRClientNameRequired, registrationError{http.StatusBadRequest, "invalid_client_metadata", "client_name is required"}},
	{port.ErrDCRPayloadInvalid, registrationError{http.StatusBadRequest, "invalid_client_metadata", "the client metadata is not valid"}},
	{port.ErrDCRTargetUnknown, registrationError{http.StatusBadRequest, "invalid_client_metadata", "the client metadata is not valid"}},
	{port.ErrDCRTargetDisabled, registrationError{http.StatusBadRequest, "invalid_client_metadata", "the client metadata is not valid"}},
	{port.ErrDCRPublicOnConfidential, registrationError{http.StatusBadRequest, "invalid_client_metadata", "the client metadata is not valid"}},
}

// writeRegistrationError answers a refused registration with the code of RFC 7591 for it, and a failure of the server with a 503
// that explains nothing. The reason that the domain gave is in the log; it is not in the answer.
func (h *RegistrationHandler) writeRegistrationError(w http.ResponseWriter, err error) {
	for _, m := range registrationErrors {
		if errors.Is(err, m.sentinel) {
			h.writeJSONError(w, m.answer.status, m.answer.code, m.answer.description)
			return
		}
	}
	slog.Error("dynamic client registration failed", "err", err)
	h.writeJSONError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the server could not register the client, retry later")
}
