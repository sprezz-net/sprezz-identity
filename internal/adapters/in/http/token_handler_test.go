package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helper function to build a pre-authenticated client request context matching ClientAuthMiddleware outputs
func buildMockAuthenticatedContext(tenantID uuid.UUID, clientID string, isAuthenticated bool) context.Context {
	ctx := context.Background()
	ctx = context.WithValue(ctx, TenantIDContextKey, tenantID)
	ctx = context.WithValue(ctx, ClientIDContextKey, clientID)
	ctx = context.WithValue(ctx, ClientAuthFlagKey, isAuthenticated)
	ctx = context.WithValue(ctx, AppContextKey, &model.Application{ClientID: clientID, IsEnabled: true})
	ctx = context.WithValue(ctx, ProfileContextKey, &model.ApplicationProfile{IsEnabled: true})
	ctx = context.WithValue(ctx, GroupContextKey, &model.ApplicationGroup{IsEnabled: true})
	return ctx
}

func TestTokenHandler_HandleTokenRequest_ClientCredentials_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", Scheme: "https", IsActive: true}
	secret := "supersecret"
	fakeHash := "$argon2id$v=19$m=65536,t=3,p=4$storedsecurecredentialhash"

	tuc := portmock.NewTenantUseCaseMock(ctrl)
	fuc := portmock.NewFederatedLoginUseCaseMock(ctrl)
	suc := portmock.NewSSOSessionUseCaseMock(ctrl)
	upuc := portmock.NewUserProfileUseCaseMock(ctrl)
	uruc := portmock.NewUserRegistrationUseCaseMock(ctrl)

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetApplicationByClientIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{
				ClientID:         "cc-client",
				ClientSecretHash: &fakeHash,
			},
			&model.ApplicationProfile{
				TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
			},
			&model.ApplicationGroup{},
			nil
	})

	crypto.CompareCredentialMock.Expect(fakeHash, secret).Return(true, nil)

	auth.ExchangeClientCredentialsMock.Set(func(ctx context.Context, cmd port.ExchangeClientCredentialsCommand) (*model.TokenSetResponse, error) {
		return &model.TokenSetResponse{
			AccessToken: "mock-access-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		}, nil
	})

	adapter := NewHttpAdapter(tuc, auth, fuc, nil, suc, upuc, uruc, portmock.NewLocalAuthUseCaseMock(ctrl), nil, nil, nil, storage, crypto, "unittest", "admin-domain.com")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewBufferString("grant_type=client_credentials&client_id=cc-client&client_secret=supersecret"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "mock-access-token") {
		t.Fatalf("expected response to contain access token")
	}
}

func TestTokenHandler_HandleTokenRequest_AuthCodeExchange_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", Scheme: "https", IsActive: true}

	tuc := portmock.NewTenantUseCaseMock(ctrl)
	fuc := portmock.NewFederatedLoginUseCaseMock(ctrl)
	suc := portmock.NewSSOSessionUseCaseMock(ctrl)
	upuc := portmock.NewUserProfileUseCaseMock(ctrl)
	uruc := portmock.NewUserRegistrationUseCaseMock(ctrl)

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetApplicationByClientIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "ac-client"},
			&model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodNone},
			&model.ApplicationGroup{},
			nil
	})

	auth.ExchangeCodeForTokensMock.Set(func(ctx context.Context, cmd port.ExchangeCodeForTokensCommand) (*model.TokenSetResponse, error) {
		return &model.TokenSetResponse{
			AccessToken:  "at-123",
			IDToken:      "id-123",
			RefreshToken: "rt-123",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
		}, nil
	})

	adapter := NewHttpAdapter(tuc, auth, fuc, nil, suc, upuc, uruc, portmock.NewLocalAuthUseCaseMock(ctrl), nil, nil, nil, storage, crypto, "unittest", "admin-domain.com")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewBufferString("grant_type=authorization_code&client_id=ac-client&code=code123&code_verifier=verifier123"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "at-123") || !strings.Contains(rec.Body.String(), "id-123") {
		t.Fatalf("response missing expected tokens: %s", rec.Body.String())
	}
}

func TestTokenHandler_HandleTokenRequest_InvalidGrantType(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", Scheme: "https", IsActive: true}

	tuc := portmock.NewTenantUseCaseMock(ctrl)
	fuc := portmock.NewFederatedLoginUseCaseMock(ctrl)
	suc := portmock.NewSSOSessionUseCaseMock(ctrl)
	upuc := portmock.NewUserProfileUseCaseMock(ctrl)
	uruc := portmock.NewUserRegistrationUseCaseMock(ctrl)

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetApplicationByClientIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "cc-client"},
			&model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodNone},
			&model.ApplicationGroup{},
			nil
	})

	adapter := NewHttpAdapter(tuc, auth, fuc, nil, suc, upuc, uruc, portmock.NewLocalAuthUseCaseMock(ctrl), nil, nil, nil, storage, crypto, "unittest", "admin-domain.com")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewBufferString("grant_type=invalid_grant&client_id=cc-client"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", rec.Code)
	}
}

func TestTokenHandler_HandleTokenRequest_AuthorizationCode_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	authMock := portmock.NewAuthUseCaseMock(ctrl)
	handler := NewTokenHandler(authMock, nil, nil)

	tenantID := uuid.New()
	clientID := "test-client-app"
	ctx := buildMockAuthenticatedContext(tenantID, clientID, true)

	authMock.ExchangeCodeForTokensMock.Set(func(ctx context.Context, cmd port.ExchangeCodeForTokensCommand) (*model.TokenSetResponse, error) {
		if cmd.Code != "valid-auth-code" || cmd.CodeVerifier != "valid-verifier" {
			t.Errorf("unexpected parameters passed to authorization code use-case")
		}
		return &model.TokenSetResponse{
			AccessToken:  "mock-access-token",
			IDToken:      "mock-id-token",
			RefreshToken: "mock-refresh-token",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
		}, nil
	})

	form := url.Values{}
	form.Set("grant_type", string(model.GrantTypeAuthorizationCode))
	form.Set("code", "valid-auth-code")
	form.Set("code_verifier", "valid-verifier")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.HandleTokenRequest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var resp model.TokenSetResponse
	_ = json.NewDecoder(rec.Body).Decode(&resp)
	if resp.AccessToken != "mock-access-token" {
		t.Errorf("expected access token match, got: %s", resp.AccessToken)
	}
}

func TestTokenHandler_HandleTokenRequest_RefreshToken_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	authMock := portmock.NewAuthUseCaseMock(ctrl)
	handler := NewTokenHandler(authMock, nil, nil)

	tenantID := uuid.New()
	clientID := "test-client-app"
	ctx := buildMockAuthenticatedContext(tenantID, clientID, true)

	authMock.RotateRefreshTokenMock.Set(func(ctx context.Context, cmd port.RotateRefreshTokenCommand) (*model.TokenSetResponse, error) {
		if cmd.RefreshToken != "active-refresh-token" {
			t.Errorf("unexpected refresh token parameter passed downstream")
		}
		return &model.TokenSetResponse{
			AccessToken:  "rotated-access-token",
			RefreshToken: "new-refresh-token-child",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
		}, nil
	})

	form := url.Values{}
	form.Set("grant_type", string(model.GrantTypeRefreshToken))
	form.Set("refresh_token", "active-refresh-token")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.HandleTokenRequest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var resp model.TokenSetResponse
	_ = json.NewDecoder(rec.Body).Decode(&resp)
	if resp.AccessToken != "rotated-access-token" {
		t.Errorf("expected token rotation pass, got: %s", resp.AccessToken)
	}
}

func TestTokenHandler_HandleTokenRequest_TokenExchange_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	authMock := portmock.NewAuthUseCaseMock(ctrl)
	handler := NewTokenHandler(authMock, nil, nil)

	tenantID := uuid.New()
	clientID := "test-client-app"
	ctx := buildMockAuthenticatedContext(tenantID, clientID, true)

	authMock.ExchangeExternalTokenMock.Set(func(ctx context.Context, tenantIDParam uuid.UUID, clID string, subToken string, subTokenType model.TokenType) (*model.TokenSetResponse, error) {
		if tenantIDParam != tenantID || clID != clientID || subToken != "external-jwt-assertion" || subTokenType != model.TokenTypeIDToken {
			t.Errorf("mismatched RFC 8693 dynamic exchange parameters passed to service loop")
		}
		return &model.TokenSetResponse{
			AccessToken: "native-federated-access-token",
			TokenType:   "Bearer",
			ExpiresIn:   1800,
		}, nil
	})

	form := url.Values{}
	form.Set("grant_type", string(model.GrantTypeTokenExchange))
	form.Set("subject_token", "external-jwt-assertion")
	form.Set("subject_token_type", string(model.TokenTypeIDToken))

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.HandleTokenRequest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var resp model.TokenSetResponse
	_ = json.NewDecoder(rec.Body).Decode(&resp)
	if resp.AccessToken != "native-federated-access-token" {
		t.Errorf("expected successful external identity translation mapping, got: %s", resp.AccessToken)
	}
}

// A foreign token that is refused is the client's fault, not the server's: invalid_grant with a 400, as RFC 6749 says, and
// never a 500 that would look like a fault of this server. A refusal of the client is invalid_client. What the refusal says
// is the text of the service, which names the reason and not the token.
func TestTokenHandler_HandleTokenRequest_TokenExchangeRefusalsAreTheClientsAndNotTheServers(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"a token that cannot be trusted": {fmt.Errorf("%w: signature verification failed", port.ErrInvalidGrant), http.StatusBadRequest, "invalid_grant"},
		"a user who may not sign in":     {fmt.Errorf("%w: the user is not allowed to sign in: %w", port.ErrInvalidGrant, model.ErrAccountBlocked), http.StatusBadRequest, "invalid_grant"},
		"a client that is switched off":  {fmt.Errorf("%w: target application is disabled", port.ErrInvalidClient), http.StatusUnauthorized, "invalid_client"},
		"a tenant that is switched off":  {port.ErrTenantInactive, http.StatusForbidden, "access_denied"},
		"a fault of the server":          {errors.New("the store is down"), http.StatusInternalServerError, "server_error"},
	} {
		t.Run(name, func(t *testing.T) {
			ctrl := minimock.NewController(t)
			authMock := portmock.NewAuthUseCaseMock(ctrl)
			authMock.ExchangeExternalTokenMock.Return(nil, c.err)
			handler := NewTokenHandler(authMock, nil, nil)
			form := url.Values{"grant_type": {string(model.GrantTypeTokenExchange)}, "subject_token": {"x"}, "subject_token_type": {string(model.TokenTypeIDToken)}}
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()

			handler.HandleTokenRequest(rec, req.WithContext(buildMockAuthenticatedContext(uuid.New(), "c", true)))

			assert.Equal(t, c.status, rec.Code)
			assert.Contains(t, rec.Body.String(), `"error":"`+c.code+`"`)
		})
	}
}

func TestTokenHandler_HandleTokenRequest_InvalidContentType(t *testing.T) {
	handler := NewTokenHandler(nil, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
	req.Header.Set("Content-Type", "application/json") // VIOLATION: Mandatory urlencoded header missing
	rec := httptest.NewRecorder()

	handler.HandleTokenRequest(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected HTTP 400 Bad Request, got %d", rec.Code)
	}
}

func TestTokenHandler_HandleTokenRequest_ClientCredentials_Unauthenticated(t *testing.T) {
	handler := NewTokenHandler(nil, nil, nil)

	tenantID := uuid.New()
	clientID := "secure-confidential-app"
	ctx := buildMockAuthenticatedContext(tenantID, clientID, false) // VIOLATION: Client flag unauthenticated

	form := url.Values{}
	form.Set("grant_type", string(model.GrantTypeClientCredentials))

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.HandleTokenRequest(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected HTTP 401 Unauthorized for client credentials breach, got %d", rec.Code)
	}
}

// =============================================================================
// Token endpoint: failed client authentication is limited through the real router
// =============================================================================

func TestTokenEndpoint_FailedClientAuthenticationIsLimitedPerAddressAndClient(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, storage, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tenant := &model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) { return tenant, nil })
	storage.GetApplicationByClientIDMock.Optional().Return(nil, nil, nil, port.ErrApplicationNotFound)
	adapter.cryptoPort.(*portmock.CryptoMock).CompareAgainstDummyMock.Optional().Return()
	adapter.WithRateLimiter(memory.NewRateLimiter(portmock.NewMockClock(time.Now()), 0), tight())
	attempt := func(remote string) int {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"nobody"}, "client_secret": {"guess"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = "test.com"
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		adapter.Router().ServeHTTP(rec, req)
		return rec.Code
	}

	assert.Equal(t, http.StatusUnauthorized, attempt("203.0.113.7:1"))
	assert.Equal(t, http.StatusUnauthorized, attempt("203.0.113.7:2"))
	assert.Equal(t, http.StatusTooManyRequests, attempt("203.0.113.7:3"))
	assert.Equal(t, http.StatusUnauthorized, attempt("198.51.100.9:1"), "another address is still answered as before")
}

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

func TestHttpAdapter_PAR_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, storage, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetApplicationByClientIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "test-client"},
			&model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodNone},
			&model.ApplicationGroup{},
			nil
	})

	auth.ProcessPushedAuthorizationMock.Set(func(ctx context.Context, cmd port.PushedAuthCommand) (*port.PushedAuthResponse, error) {
		return &port.PushedAuthResponse{
			RequestURI: "urn:ietf:params:oauth:request_uri:session123",
			ExpiresIn:  300,
		}, nil
	})

	req := httptest.NewRequest(http.MethodPost, "/oauth/par", strings.NewReader("client_id=test-client&redirect_uri=https://test.com/callback&scope=openid"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected status 201, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["request_uri"] != "urn:ietf:params:oauth:request_uri:session123" {
		t.Fatalf("unexpected PAR request URI response: %v", resp)
	}
}

func TestHttpAdapter_Introspect_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, storage, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetApplicationByClientIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "test-client"},
			&model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodNone},
			&model.ApplicationGroup{},
			nil
	})

	auth.ProcessTokenIntrospectionMock.Set(func(ctx context.Context, cmd port.IntrospectTokenCommand) (*model.IntrospectionResponse, error) {
		return &model.IntrospectionResponse{
			Active:    true,
			ClientID:  cmd.ClientID,
			Subject:   "user-123",
			ExpiresAt: 1234567,
		}, nil
	})

	req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader("client_id=test-client&token=token-to-introspect"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["active"] != true || resp["sub"] != "user-123" {
		t.Fatalf("unexpected introspection response: %v", resp)
	}
}

func TestHttpAdapter_Revoke_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, storage, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	storage.GetApplicationByClientIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return &model.Application{ClientID: "test-client"},
			&model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodNone},
			&model.ApplicationGroup{},
			nil
	})

	auth.ProcessTokenRevocationMock.Set(func(ctx context.Context, cmd port.RevokeTokenCommand) error {
		if cmd.ClientID != "test-client" || cmd.TokenString != "token-to-revoke" {
			t.Errorf("unexpected parameters: clientID=%s, token=%s", cmd.ClientID, cmd.TokenString)
		}
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader("client_id=test-client&token=token-to-revoke"))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}
}
