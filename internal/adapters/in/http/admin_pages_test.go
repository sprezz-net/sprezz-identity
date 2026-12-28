package http

import (
	"context"
	"errors"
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
)

const testSessionSecret = "opaque-admin-session"

// pagesFixture is an adapter with a valid admin session and mocked application and identity provider use cases.
type pagesFixture struct {
	t        *testing.T
	adapter  *HttpAdapter
	apps     *portmock.AdminApplicationUseCaseMock
	idps     *portmock.IdentityProviderUseCaseMock
	storage  *portmock.StorageMock
	users    *portmock.AdminUserUseCaseMock
	tenants  *portmock.AdminTenantUseCaseMock
	tenant   *model.Tenant
	tenantID uuid.UUID
	userID   uuid.UUID
}

func newPagesFixture(t *testing.T) *pagesFixture {
	t.Helper()
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	tuc := portmock.NewTenantUseCaseMock(ctrl)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	apps := portmock.NewAdminApplicationUseCaseMock(ctrl)
	idps := portmock.NewIdentityProviderUseCaseMock(ctrl)
	users := portmock.NewAdminUserUseCaseMock(ctrl)
	tenantsUC := portmock.NewAdminTenantUseCaseMock(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: testAdminHost, Name: "Administrative Tenant", IsSystem: true, Scheme: "http", IsActive: true}
	userID := uuid.New()

	tuc.ResolveTenantContextMock.Optional().Set(func(ctx context.Context, host string) (*model.Tenant, error) { return tenant, nil })
	storage.GetPartitionByAliasMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, alias string) (*model.Partition, error) {
		return &model.Partition{ID: testAdminPartition, TenantID: tID, AliasName: alias}, nil
	})
	sso.BuildSessionCookieMock.Optional().Set(func(ctx context.Context, cmd port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: testAdminCookieName}, nil
	})
	sessions := stubSessions(sso)
	sessions[testSessionSecret] = &model.SSOSession{ID: uuid.New(), TenantID: tenantID, PartitionID: testAdminPartition, UserProfileID: userID}
	storage.GetUserProfileByIDAndPartitionAliasMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, alias string, id uuid.UUID) (*model.UserProfile, error) {
		return &model.UserProfile{ID: userID, TenantID: tID, PartitionID: testAdminPartition, LifecycleState: model.LifecycleActivated}, nil
	})

	adapter := NewHttpAdapter(tuc, portmock.NewAuthUseCaseMock(ctrl), portmock.NewFederatedLoginUseCaseMock(ctrl), nil, sso,
		portmock.NewUserProfileUseCaseMock(ctrl), portmock.NewUserRegistrationUseCaseMock(ctrl), portmock.NewLocalAuthUseCaseMock(ctrl),
		apps, nil, idps, storage, portmock.NewCryptoMock(ctrl), "unittest", testAdminHost)

	adapter.WithAdminUserUseCase(users).WithAdminTenantUseCase(tenantsUC)

	return &pagesFixture{t: t, adapter: adapter, users: users, tenants: tenantsUC, apps: apps, idps: idps, storage: storage, tenant: tenant, tenantID: tenantID, userID: userID}
}

// do issues a request carrying a valid admin session. Extra headers and a form body are optional.
func (f *pagesFixture) do(method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.Host = testAdminHost
	req.AddCookie(&http.Cookie{Name: testAdminCookieName, Value: testSessionSecret})
	req.Header.Set("Sec-Fetch-Site", "same-origin") // a page of the console sent it; a test that wants otherwise overrides it
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.adapter.Router().ServeHTTP(rec, req)
	return rec
}

// htmx marks a request as an htmx navigation, which receives fragments instead of full pages.
func htmx() map[string]string {
	return map[string]string{model.HeaderHxRequest: "true"}
}

func (f *pagesFixture) stubDashboard(apps int, groups []model.ApplicationGroup, profiles []model.ApplicationProfile) {
	f.apps.GetApplicationDashboardMock.Optional().Set(func(ctx context.Context, tID uuid.UUID) ([]model.ApplicationSummary, []model.ApplicationProfile, []model.ApplicationGroup, error) {
		return make([]model.ApplicationSummary, apps), profiles, groups, nil
	})
}

func TestAdminErrorStatus(t *testing.T) {
	verr := port.NewValidationError()
	verr.Add("allowed_idps", "at least one sign-in method is required")

	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantSafe   bool
	}{
		{name: "validation", err: verr, wantStatus: http.StatusUnprocessableEntity},
		{name: "wrapped validation", err: fmt.Errorf("wrap: %w", verr), wantStatus: http.StatusUnprocessableEntity},
		{name: "system managed", err: port.ErrSystemManaged, wantStatus: http.StatusForbidden},
		{name: "wrapped system managed", err: fmt.Errorf("wrap: %w", port.ErrSystemManaged), wantStatus: http.StatusForbidden},
		{name: "in use", err: port.ErrInUse, wantStatus: http.StatusConflict},
		{name: "application not found", err: port.ErrApplicationNotFound, wantStatus: http.StatusNotFound},
		{name: "group not found", err: fmt.Errorf("wrap: %w", port.ErrGroupNotFound), wantStatus: http.StatusNotFound},
		{name: "profile not found", err: port.ErrProfileNotFound, wantStatus: http.StatusNotFound},
		{name: "tenant not found", err: port.ErrTenantNotFound, wantStatus: http.StatusNotFound},
		{name: "unknown errors are sanitized", err: errors.New("pq: password authentication failed for user admin"), wantStatus: http.StatusInternalServerError, wantSafe: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, message := adminErrorStatus(tt.err)
			assert.Equal(t, tt.wantStatus, status)
			assert.NotEmpty(t, message)
			if tt.wantSafe {
				assert.NotContains(t, message, "password", "internal error text must never reach the browser")
			}
		})
	}
}
