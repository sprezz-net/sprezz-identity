package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tokenRequest(t *testing.T, grant string, dpopHeaders ...string) *http.Request {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", grant)
	form.Set("code", "code-1")
	form.Set("refresh_token", "rt-1")
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, h := range dpopHeaders {
		req.Header.Add("DPoP", h)
	}
	return req.WithContext(buildMockAuthenticatedContext(uuid.New(), "client", true))
}

// The DPoP header of the request reaches the grant that issues the tokens, for each grant, and the response says DPoP.
func TestTokenHandler_TheDPoPHeaderReachesEveryGrant(t *testing.T) {
	response := &model.TokenSetResponse{AccessToken: "at", TokenType: "DPoP", ExpiresIn: 60}
	tests := []struct {
		grant string
		wire  func(auth *portmock.AuthUseCaseMock, got *string)
	}{
		{string(model.GrantTypeAuthorizationCode), func(auth *portmock.AuthUseCaseMock, got *string) {
			auth.ExchangeCodeForTokensMock.Set(func(_ context.Context, cmd port.ExchangeCodeForTokensCommand) (*model.TokenSetResponse, error) {
				*got = cmd.DPoPProof
				return response, nil
			})
		}},
		{string(model.GrantTypeRefreshToken), func(auth *portmock.AuthUseCaseMock, got *string) {
			auth.RotateRefreshTokenMock.Set(func(_ context.Context, cmd port.RotateRefreshTokenCommand) (*model.TokenSetResponse, error) {
				*got = cmd.DPoPProof
				return response, nil
			})
		}},
		{string(model.GrantTypeClientCredentials), func(auth *portmock.AuthUseCaseMock, got *string) {
			auth.ExchangeClientCredentialsMock.Set(func(_ context.Context, cmd port.ExchangeClientCredentialsCommand) (*model.TokenSetResponse, error) {
				*got = cmd.DPoPProof
				return response, nil
			})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.grant, func(t *testing.T) {
			auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
			var got string
			tc.wire(auth, &got)
			rec := httptest.NewRecorder()

			NewTokenHandler(auth, nil, nil).HandleTokenRequest(rec, tokenRequest(t, tc.grant, "the.proof.jwt"))

			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, "the.proof.jwt", got)
			assert.Contains(t, rec.Body.String(), `"token_type":"DPoP"`)
		})
	}
}

func TestTokenHandler_NoDPoPHeaderMeansNoProof(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	got := "unset"
	auth.ExchangeCodeForTokensMock.Set(func(_ context.Context, cmd port.ExchangeCodeForTokensCommand) (*model.TokenSetResponse, error) {
		got = cmd.DPoPProof
		return &model.TokenSetResponse{AccessToken: "at", TokenType: "Bearer"}, nil
	})

	NewTokenHandler(auth, nil, nil).HandleTokenRequest(httptest.NewRecorder(), tokenRequest(t, string(model.GrantTypeAuthorizationCode)))

	assert.Empty(t, got)
}

// RFC 9449 section 4.3: more than one DPoP header is refused before anything is issued.
func TestTokenHandler_MoreThanOneDPoPHeaderIsRefused(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	rec := httptest.NewRecorder()

	NewTokenHandler(auth, nil, nil).HandleTokenRequest(rec, tokenRequest(t, string(model.GrantTypeAuthorizationCode), "one", "two"))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_dpop_proof")
}

// A refused proof is answered as RFC 9449 section 5 says: 400 with the error invalid_dpop_proof.
func TestTokenHandler_ARefusedProofIsAnInvalidDPoPProofError(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	auth.ExchangeCodeForTokensMock.Return(nil, fmt.Errorf("%w: htm does not match", port.ErrInvalidDPoPProof))
	rec := httptest.NewRecorder()

	NewTokenHandler(auth, nil, nil).HandleTokenRequest(rec, tokenRequest(t, string(model.GrantTypeAuthorizationCode), "p"))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "invalid_dpop_proof", body["error"])
}
