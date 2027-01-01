package http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHttpAdapter_UserInfo_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tenantID := uuid.New()
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) {
		return &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}, nil
	})

	auth.ProcessUserInfoRequestMock.Set(func(ctx context.Context, cmd port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
		if cmd.TenantID != tenantID {
			t.Errorf("userinfo must be asked for the tenant of the host, got %s", cmd.TenantID)
		}
		if !strings.Contains(cmd.AuthorizationHeader, "token123") {
			t.Errorf("unexpected authorization header: %s", cmd.AuthorizationHeader)
		}
		return &model.OIDCTokenClaims{
			BaseTokenClaims: model.BaseTokenClaims{
				Subject: "user-123",
			},
			Email:             "test@example.com",
			Name:              "Test User",
			PreferredUsername: "testuser",
		}, nil
	})

	req := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer token123")
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["sub"] != "user-123" || resp["email"] != "test@example.com" {
		t.Fatalf("unexpected userinfo response: %v", resp)
	}
}

func TestHttpAdapter_UserInfo_Unauthorized(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) {
		return &model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil
	})

	auth.ProcessUserInfoRequestMock.Set(func(ctx context.Context, cmd port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
		return nil, errors.New("invalid signature")
	})

	req := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer badtoken")
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}
}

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

// The userinfo endpoint through the real router, the real OAuth service and the in-memory store. Only the signature
// check is stubbed, because it belongs to the crypto adapter. The tests with a mocked use case cannot see what the
// router puts in the request context, which is what these are about.

const userinfoHost = "tenant.example.com"

type userinfoWorld struct {
	handler  http.Handler
	tenant   *model.Tenant
	subject  uuid.UUID
	storage  *memory.Storage
	crypto   *portmock.CryptoMock
	profile  model.UserProfile
	adapter  *HttpAdapter
	audience any // the aud claim of the tokens of the tenant: a string, a list, or nothing
	claimsOf func(tenantID uuid.UUID) map[string]any
}

func newUserinfoWorld(t *testing.T) *userinfoWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	ctx := context.Background()

	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	crypto := portmock.NewCryptoMock(ctrl)

	idpService := service.NewIdentityProviderService(storage, storage, crypto, clock, nil)
	tenantService := service.NewTenantService(storage, storage, clock, idpService, "production", "admin.example.com")
	tenant, err := tenantService.CreateTenant(ctx, port.CreateTenantCommand{TenantName: "Customer", DomainName: userinfoHost})
	require.NoError(t, err)
	partition, err := storage.GetPartitionByAlias(ctx, tenant.ID, model.AdminPartitionAliasName)
	require.NoError(t, err)

	subject := uuid.New()
	profile := model.UserProfile{
		ID: subject, TenantID: tenant.ID, PartitionID: partition.ID, PreferredUsername: "ada", Email: "ada@example.com",
		LifecycleState: model.LifecycleActivated,
	}
	require.NoError(t, storage.SaveUserProfile(ctx, tenant.ID, partition.ID, profile))

	w := &userinfoWorld{tenant: tenant, subject: subject, storage: storage, profile: profile}
	w.claimsOf = func(tenantID uuid.UUID) map[string]any {
		return map[string]any{
			"tid": tenantID.String(), "sub": subject.String(), "pid": model.AdminPartitionAliasName, "scope": "openid email",
			"jti": uuid.NewString(), "iss": tenant.GetBaseURI(), "client_id": "c1", "aud": w.audience, "exp": clock.Now().Add(time.Hour).Unix(), "iat": clock.Now().Unix(),
		}
	}
	w.crypto = crypto
	crypto.VerifyTokenMock.Optional().Set(func(token string) (map[string]any, error) {
		switch token {
		case "token-of-this-tenant":
			return w.claimsOf(tenant.ID), nil
		case "token-of-another-tenant":
			return w.claimsOf(uuid.New()), nil
		}
		return nil, assert.AnError
	})

	oauth := service.NewOAuthService(storage, crypto, nil, nil, clock, nil, service.NewOAuthValidatorService(idpService))
	sso := service.NewSSOSessionService(storage, crypto, clock, "production", service.SSOSessionPolicy{})
	adapter := NewHttpAdapter(tenantService, oauth, nil, nil, sso,
		portmock.NewUserProfileUseCaseMock(ctrl), portmock.NewUserRegistrationUseCaseMock(ctrl), portmock.NewLocalAuthUseCaseMock(ctrl),
		nil, storage, nil, storage, crypto, "production", "admin.example.com")
	w.adapter = adapter
	w.handler = adapter.Router()
	return w
}

func (w *userinfoWorld) userinfo(host, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, port.RouteUserInfo, nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return rec
}

func TestUserInfoEndToEnd_ATokenOfTheTenantIsAnswered(t *testing.T) {
	w := newUserinfoWorld(t)

	rec := w.userinfo(userinfoHost, "token-of-this-tenant")

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var claims map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &claims))
	assert.Equal(t, w.subject.String(), claims["sub"])
	assert.Equal(t, "ada@example.com", claims["email"])
}

func TestUserInfoEndToEnd_ATokenOfAnotherTenantIsRefused(t *testing.T) {
	w := newUserinfoWorld(t)

	rec := w.userinfo(userinfoHost, "token-of-another-tenant")

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}
