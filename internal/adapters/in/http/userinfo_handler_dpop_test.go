package http

import (
	"context"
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

// The method and the DPoP header reach the use case, which judges the proof; the URL is not taken from the request,
// where a proxy could have changed it, but built from the tenant.
func TestUserInfoHandler_PassesTheProofAndTheMethodOn(t *testing.T) {
	auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
	var got port.UserInfoRequestCommand
	auth.ProcessUserInfoRequestMock.Set(func(_ context.Context, cmd port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
		got = cmd
		return &model.OIDCTokenClaims{}, nil
	})
	req := httptest.NewRequest(http.MethodPost, "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "DPoP at-1")
	req.Header.Set("DPoP", "the.proof.jwt")
	rec := httptest.NewRecorder()

	NewUserInfoHandler(auth).HandleUserInfoRequest(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "DPoP at-1", got.AuthorizationHeader)
	assert.Equal(t, "the.proof.jwt", got.DPoPProofHeader)
	assert.Equal(t, http.MethodPost, got.HTTPMethod)
}

// A refused proof is a DPoP challenge (RFC 9449 section 7.1) that names the algorithms; any other refusal is the Bearer
// challenge it always was.
func TestUserInfoHandler_ChallengesWithTheSchemeOfTheFailure(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantStarts string
		wantAlgs   bool
	}{
		{"invalid proof", fmt.Errorf("%w: ath is wrong", port.ErrInvalidDPoPProof), http.StatusUnauthorized, `DPoP error="invalid_dpop_proof"`, true},
		{"invalid token", fmt.Errorf("%w: inactive", port.ErrInvalidGrant), http.StatusUnauthorized, `Bearer error="invalid_token"`, false},
		{"invalid request", fmt.Errorf("%w: malformed", port.ErrInvalidRequest), http.StatusBadRequest, `Bearer error="invalid_request"`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			auth := portmock.NewAuthUseCaseMock(minimock.NewController(t))
			auth.ProcessUserInfoRequestMock.Return(nil, tc.err)
			req := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
			rec := httptest.NewRecorder()

			NewUserInfoHandler(auth).HandleUserInfoRequest(rec, req)

			assert.Equal(t, tc.wantStatus, rec.Code)
			challenge := rec.Header().Get("WWW-Authenticate")
			assert.Contains(t, challenge, tc.wantStarts)
			if tc.wantAlgs {
				assert.Contains(t, challenge, `algs="RS256 ES256 EdDSA"`)
			} else {
				assert.NotContains(t, challenge, "algs=")
			}
		})
	}
}
