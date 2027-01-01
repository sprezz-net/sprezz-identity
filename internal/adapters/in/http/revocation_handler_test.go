package http

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

// revoke sends a revocation request as a public client and returns the answer, with the use case answering as given.
func revoke(t *testing.T, answer error) *httptest.ResponseRecorder {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, storage, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tenant := &model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) { return tenant, nil })
	storage.GetApplicationByClientIDMock.Set(func(context.Context, uuid.UUID, string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "test-client"}, &model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodNone}, &model.ApplicationGroup{}, nil
	})
	auth.ProcessTokenRevocationMock.Set(func(context.Context, port.RevokeTokenCommand) error { return answer })

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader("client_id=test-client&token=whatever"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()
	adapter.Router().ServeHTTP(rec, req)
	return rec
}

func TestRevocationHandler_ASuccessIsAnEmpty200(t *testing.T) {
	rec := revoke(t, nil)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestRevocationHandler_ATokenOfAnotherClientIsInvalidClientAndSaysNothingMore(t *testing.T) {
	rec := revoke(t, fmt.Errorf("%w: client ownership validation mismatch", port.ErrInvalidClient))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), `"error":"invalid_client"`)
	assert.NotContains(t, rec.Body.String(), "ownership", "the wording of the server is not the answer")
}

func TestRevocationHandler_AMissingTokenIsInvalidRequest(t *testing.T) {
	rec := revoke(t, errors.Join(port.ErrInvalidRequest, errors.New("x")))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), `"error":"invalid_request"`)
}

// A fault of the server is the server's: the client may retry, and what went wrong is not put in the answer.
func TestRevocationHandler_AFailureOfTheServerIsA503ThatExplainsNothing(t *testing.T) {
	rec := revoke(t, errors.New("oauth_service: failed to blacklist the token: connection refused to 10.0.0.5:5432"))

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), `"error":"temporarily_unavailable"`)
	assert.NotContains(t, rec.Body.String(), "10.0.0.5")
	assert.NotContains(t, rec.Body.String(), "blacklist")
}
