package http

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// register posts a registration whose use case answers as given, and returns the answer of the endpoint.
func register(t *testing.T, answer error) (int, map[string]string) {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tenant := &model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) { return tenant, nil })
	auth.ProcessDynamicRegistrationMock.Set(func(context.Context, uuid.UUID, model.DynamicRegistrationPayload) (*port.DynamicRegistrationResult, error) {
		return nil, answer
	})
	body, err := json.Marshal(map[string]any{"client_name": "x", "redirect_uris": []string{"https://test.com/cb"}})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(body))
	req.Header.Set(model.HeaderContentType, model.ContentTypeJSON)
	req.Host = "test.com"
	rec := httptest.NewRecorder()
	adapter.Router().ServeHTTP(rec, req)
	var resp map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Code, resp
}

// Each refusal of the domain is answered with the code that RFC 7591 section 3.2.2 defines for it.
func TestRegistrationHandler_EachRefusalIsAnsweredWithTheCodeOfRFC7591(t *testing.T) {
	tests := []struct {
		sentinel error
		status   int
		code     string
	}{
		{port.ErrDCRRedirectNotAllowed, http.StatusBadRequest, "invalid_redirect_uri"},
		{port.ErrDCRStatementRequired, http.StatusBadRequest, "invalid_software_statement"},
		{port.ErrDCRStatementInvalid, http.StatusBadRequest, "invalid_software_statement"},
		{port.ErrDCRDisabled, http.StatusForbidden, "access_denied"},
		{port.ErrDCRAnchorNotConfigured, http.StatusForbidden, "access_denied"},
		{port.ErrDCRClientNameRequired, http.StatusBadRequest, "invalid_client_metadata"},
		{port.ErrDCRPayloadInvalid, http.StatusBadRequest, "invalid_client_metadata"},
		{port.ErrDCRTargetUnknown, http.StatusBadRequest, "invalid_client_metadata"},
		{port.ErrDCRTargetDisabled, http.StatusBadRequest, "invalid_client_metadata"},
		{port.ErrDCRPublicOnConfidential, http.StatusBadRequest, "invalid_client_metadata"},
	}
	for _, tt := range tests {
		t.Run(tt.sentinel.Error(), func(t *testing.T) {
			status, resp := register(t, fmt.Errorf("%w: a sentence that names %s", port.ErrInvalidRequest, tt.sentinel))
			assert.Equal(t, http.StatusServiceUnavailable, status, "an error that does not wrap the sentinel is not a refusal")
			_ = resp

			status, resp = register(t, fmt.Errorf("%w: %w: the wording of the domain", port.ErrInvalidRequest, tt.sentinel))

			assert.Equal(t, tt.status, status)
			assert.Equal(t, tt.code, resp["error"])
			assert.NotContains(t, resp["error_description"], "the wording of the domain")
		})
	}
}

// What the domain formats into a message (the name of a profile, a group, a redirect URI) would tell a stranger which names
// exist. It is in the log and in the trail, and not in the answer.
func TestRegistrationHandler_TheNamesOfTheTenantAreNotInTheAnswer(t *testing.T) {
	leaks := fmt.Errorf("%w: dynamic_registration: unrecognized application profile 'internal-billing-profile': %w", port.ErrDCRTargetUnknown, port.ErrProfileNotFound)

	status, resp := register(t, leaks)

	assert.Equal(t, http.StatusBadRequest, status)
	assert.NotContains(t, resp["error_description"], "internal-billing-profile")
	assert.NotContains(t, resp["error_description"], "profile")
}

// A tenant that has no registration, one whose anchor is missing, and a tenant with an unsupported mode all say the same thing:
// the client is told that registration is not available, and not which of the three it is.
func TestRegistrationHandler_ATenantWithoutRegistrationDoesNotSayWhy(t *testing.T) {
	_, off := register(t, fmt.Errorf("%w: %w: off", port.ErrInvalidRequest, port.ErrDCRDisabled))
	_, anchor := register(t, fmt.Errorf("%w: %w: no anchor", port.ErrInvalidRequest, port.ErrDCRAnchorNotConfigured))

	assert.Equal(t, off, anchor)
}

// A fault of the server is the server's: the client may retry, and what went wrong is not in the answer.
func TestRegistrationHandler_AFailureOfTheServerIsA503ThatExplainsNothing(t *testing.T) {
	status, resp := register(t, fmt.Errorf("%w: failed to persist dynamic application entry: connection refused to 10.0.0.5:5432", port.ErrInvalidRequest))

	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, "temporarily_unavailable", resp["error"])
	assert.NotContains(t, resp["error_description"], "10.0.0.5")
}
