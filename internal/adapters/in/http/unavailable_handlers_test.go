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
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errDatabaseDown = errors.New("pq: connection refused to 10.0.0.5")

func introspectionRequest(token string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader("token="+token))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	return req
}

// A server that could not tell whether a token is active says so with a 503. A 200 with active false would end a good session at the
// resource server, and the body of the error is not for the client to read.
func TestIntrospectionHandler_AFaultOfTheServerIsNotAnAnswer(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	auth.ProcessTokenIntrospectionMock.Return(nil, fmt.Errorf("%w: %w", port.ErrTemporarilyUnavailable, errDatabaseDown))
	rec := httptest.NewRecorder()

	NewIntrospectionHandler(auth).HandleIntrospectionRequest(rec, introspectionRequest("t"))

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Contains(t, rec.Body.String(), "temporarily_unavailable")
	assert.NotContains(t, rec.Body.String(), "active")
	assert.NotContains(t, rec.Body.String(), "10.0.0.5", "nothing of the cause is given to the client")
}

// What was a refusal before is still a 200 with active false.
func TestIntrospectionHandler_ARefusalIsStillInactive(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	auth.ProcessTokenIntrospectionMock.Return(nil, port.ErrInvalidClient)
	rec := httptest.NewRecorder()

	NewIntrospectionHandler(auth).HandleIntrospectionRequest(rec, introspectionRequest("t"))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"active":false}`, rec.Body.String())
}

func TestUserInfoHandler_AFaultOfTheServerIsNotTheRefusalOfAToken(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	auth.ProcessUserInfoRequestMock.Set(func(context.Context, port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
		return nil, fmt.Errorf("%w: %w", port.ErrTemporarilyUnavailable, errDatabaseDown)
	})
	req := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer at-1")
	rec := httptest.NewRecorder()

	NewUserInfoHandler(auth).HandleUserInfoRequest(rec, req)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "the token was not refused, so the client has nothing to fix")
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Contains(t, rec.Body.String(), "temporarily_unavailable")
	assert.NotContains(t, rec.Body.String(), "10.0.0.5", "nothing of the cause is given to the client")
}
