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

type UserInfoHandler struct {
	authUseCase port.AuthUseCase
	rates       *rateGate
}

func NewUserInfoHandler(auc port.AuthUseCase) *UserInfoHandler {
	return &UserInfoHandler{
		authUseCase: auc,
	}
}

// WithRateGate gives the handler the limiter that bounds how often userinfo may be asked for.
func (h *UserInfoHandler) WithRateGate(g *rateGate) *UserInfoHandler {
	h.rates = g
	return h
}

// Routes mounts the endpoint. Its caller is the holder of an access token and no client, so it is counted by tenant and address, before the
// token is looked at: what the limit is for is the reads that looking costs.
func (h *UserInfoHandler) Routes(r chi.Router) {
	limit := h.rates.limitJSONPerTenant("userinfo", func(p port.RateLimitPolicy) port.RateRule { return p.UserInfo })
	r.With(limit).Get(port.RouteUserInfo, h.HandleUserInfoRequest)
	r.With(limit).Post(port.RouteUserInfo, h.HandleUserInfoRequest)
}

func (h *UserInfoHandler) HandleUserInfoRequest(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())

	// 1. Map HTTP Transport parameter blocks directly into the Port Command envelope
	cmd := port.UserInfoRequestCommand{
		TenantID:            tenantUUID,
		AuthorizationHeader: r.Header.Get("Authorization"),
		DPoPProofHeader:     r.Header.Get("DPoP"),
		HTTPMethod:          r.Method,
	}

	// 2. Pure Delegation: Execute validations, token parsing, and claims filtering in the domain service
	claims, err := h.authUseCase.ProcessUserInfoRequest(r.Context(), cmd)
	if errors.Is(err, port.ErrTemporarilyUnavailable) {
		// A fault of the server, not a token that is refused: no challenge, and nothing of the cause.
		slog.Error("userinfo request failed", "err", err)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "temporarily_unavailable", "error_description": "the server could not answer, retry later"})
		return
	}
	if err != nil {
		h.writeSpecCompliantOIDCError(w, err)
		return
	}

	// 3. Success Output Generation
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(claims)
}

// writeSpecCompliantOIDCError maps domain failures into the WWW-Authenticate challenge of RFC 6750, and of RFC 9449 when
// the failure is about a DPoP proof. The challenge names the algorithms a proof may use, so a client can pick its key.
func (h *UserInfoHandler) writeSpecCompliantOIDCError(w http.ResponseWriter, err error) {
	errCode := "invalid_token"
	scheme := model.TokenSchemeBearer
	statusCode := http.StatusUnauthorized

	switch {
	case errors.Is(err, port.ErrInvalidDPoPProof):
		errCode = "invalid_dpop_proof"
		scheme = model.TokenSchemeDPoP
	case errors.Is(err, port.ErrInvalidRequest):
		errCode = "invalid_request"
		statusCode = http.StatusBadRequest
	}

	challenge := scheme + ` error="` + errCode + `", error_description="` + err.Error() + `"`
	if scheme == model.TokenSchemeDPoP {
		challenge += `, algs="` + strings.Join(model.SignatureAlgorithmNames(model.SupportedSignatureAlgorithms()), " ") + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": err.Error(),
	})
}
