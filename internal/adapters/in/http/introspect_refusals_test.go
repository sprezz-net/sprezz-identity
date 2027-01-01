package http

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What the use case refuses is not an answer about the token. A client that may not ask is a 401 with the challenge (RFC 7662
// section 2.3), a request without a token is a 400, and an error that nobody expected is a fault of the server and not "inactive".
func TestIntrospectionHandler_EveryFailureHasItsOwnStatusAndNoneIsInactive(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		status    int
		code      string
		challenge bool
	}{
		{"client not authentic", fmt.Errorf("%w: %w: x", port.ErrInvalidClient, port.ErrClientNotAuthentic), http.StatusUnauthorized, "invalid_client", true},
		{"invalid client", port.ErrInvalidClient, http.StatusUnauthorized, "invalid_client", true},
		{"missing token", fmt.Errorf("%w: missing", port.ErrInvalidRequest), http.StatusBadRequest, "invalid_request", false},
		{"unexpected", errors.New("boom: 10.0.0.5"), http.StatusServiceUnavailable, "temporarily_unavailable", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
			auth.ProcessTokenIntrospectionMock.Return(nil, tc.err)
			rec := httptest.NewRecorder()

			NewIntrospectionHandler(auth).HandleIntrospectionRequest(rec, introspectionRequest("t"))

			assert.Equal(t, tc.status, rec.Code)
			assert.Contains(t, rec.Body.String(), tc.code)
			assert.NotContains(t, rec.Body.String(), "active")
			assert.NotContains(t, rec.Body.String(), "10.0.0.5")
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			if tc.challenge {
				assert.Equal(t, clientAuthChallenge, rec.Header().Get("WWW-Authenticate"))
			} else {
				assert.Empty(t, rec.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

// The method the client authenticates with is the one of its profile, read from the context the perimeter filled in.
func TestIntrospectionHandler_TellsTheUseCaseHowTheClientAuthenticates(t *testing.T) {
	for _, method := range []model.TokenEndpointAuthMethod{model.AuthMethodClientSecretBasic, model.AuthMethodNone} {
		t.Run(string(method), func(t *testing.T) {
			auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
			var got port.IntrospectTokenCommand
			auth.ProcessTokenIntrospectionMock.Set(func(_ context.Context, cmd port.IntrospectTokenCommand) (*model.IntrospectionResponse, error) {
				got = cmd
				return &model.IntrospectionResponse{Active: true}, nil
			})
			req := introspectionRequest("t")
			ctx := context.WithValue(req.Context(), ProfileContextKey, &model.ApplicationProfile{TokenEndpointAuthMethod: method})
			ctx = context.WithValue(ctx, ClientAuthFlagKey, true)

			NewIntrospectionHandler(auth).HandleIntrospectionRequest(httptest.NewRecorder(), req.WithContext(ctx))

			assert.Equal(t, string(method), got.ClientAuthMethod)
		})
	}
}

// No profile in the context means the perimeter did not run; the command then says nothing of the method, which the use case refuses.
func TestIntrospectionHandler_WithoutAProfileTheMethodIsEmpty(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	var got port.IntrospectTokenCommand
	auth.ProcessTokenIntrospectionMock.Set(func(_ context.Context, cmd port.IntrospectTokenCommand) (*model.IntrospectionResponse, error) {
		got = cmd
		return nil, port.ErrInvalidClient
	})

	rec := httptest.NewRecorder()
	NewIntrospectionHandler(auth).HandleIntrospectionRequest(rec, introspectionRequest("t"))

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Empty(t, got.ClientAuthMethod)
}
