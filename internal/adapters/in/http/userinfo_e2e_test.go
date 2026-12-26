package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// The userinfo endpoint through the real router, the real OAuth service and the in-memory store. Only the signature
// check is stubbed, because it belongs to the crypto adapter. The tests with a mocked use case cannot see what the
// router puts in the request context, which is what these are about.

const userinfoHost = "tenant.example.com"

type userinfoWorld struct {
	handler  http.Handler
	tenant   *model.Tenant
	subject  uuid.UUID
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
	require.NoError(t, storage.SaveUserProfile(ctx, tenant.ID, partition.ID, model.UserProfile{
		ID: subject, TenantID: tenant.ID, PartitionID: partition.ID, PreferredUsername: "ada", Email: "ada@example.com",
		LifecycleState: model.LifecycleActivated,
	}))

	w := &userinfoWorld{tenant: tenant, subject: subject}
	w.claimsOf = func(tenantID uuid.UUID) map[string]any {
		return map[string]any{
			"tid": tenantID.String(), "sub": subject.String(), "pid": model.AdminPartitionAliasName, "scope": "openid email",
			"jti": uuid.NewString(), "iss": tenant.GetBaseURI(), "client_id": "c1", "exp": clock.Now().Add(time.Hour).Unix(), "iat": clock.Now().Unix(),
		}
	}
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
