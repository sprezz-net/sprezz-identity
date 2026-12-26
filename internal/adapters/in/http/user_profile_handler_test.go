package http

import (
	"context"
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
)

func buildLocalProfileTestAdapter(ctrl *minimock.Controller) (*HttpAdapter, *portmock.UserProfileUseCaseMock, *portmock.SSOSessionUseCaseMock, *portmock.TenantUseCaseMock) {
	storage := portmock.NewStorageMock(ctrl)
	auth := portmock.NewAuthUseCaseMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	tuc := portmock.NewTenantUseCaseMock(ctrl)
	fuc := portmock.NewFederatedLoginUseCaseMock(ctrl)
	suc := portmock.NewSSOSessionUseCaseMock(ctrl)
	upuc := portmock.NewUserProfileUseCaseMock(ctrl)
	uruc := portmock.NewUserRegistrationUseCaseMock(ctrl)
	lauc := portmock.NewLocalAuthUseCaseMock(ctrl)

	adapter := NewHttpAdapter(tuc, auth, fuc, nil, suc, upuc, uruc, lauc, nil, nil, nil, storage, crypto, "unittest", "admin-domain.com")
	return adapter, upuc, suc, tuc
}

func TestHttpAdapter_ViewProfile_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, upuc, suc, tuc := buildLocalProfileTestAdapter(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}

	tuc.ResolveTenantContextMock.Set(func(ctx context.Context, host string) (*model.Tenant, error) {
		return tenant, nil
	})

	suc.BuildSessionCookieMock.Set(func(ctx context.Context, cmd port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: "spz_session", CookieValue: "bearer-token"}, nil
	})

	userUUID := uuid.New()

	suc.ResolveSessionMock.Set(func(ctx context.Context, tID uuid.UUID, cookieValue string) (*model.SSOSession, error) {
		if tID != tenantID || cookieValue != "opaque-secret" {
			return nil, port.ErrSessionNotFound
		}
		return &model.SSOSession{ID: uuid.New(), TenantID: tenantID, UserProfileID: userUUID}, nil
	})

	upuc.GetUserProfileDashboardMock.Set(func(ctx context.Context, cmd port.GetUserProfileDashboardCommand) (*port.GetUserProfileDashboardResponse, error) {
		return &port.GetUserProfileDashboardResponse{
			UserProfile: model.UserProfile{
				ID:                userUUID,
				PreferredUsername: "alice",
				Email:             "alice@example.com",
				Name:              "Alice",
			},
			Identities:     []model.UserIdentity{},
			Providers:      []model.IdentityProvider{},
			HasPasswordIDP: true,
		}, nil
	})

	req := httptest.NewRequest(http.MethodGet, "/profile", nil)
	req.Header.Set("Cookie", "spz_session=opaque-secret")
	req.Host = "test.com"
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	if !strings.Contains(body, "Alice") || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("profile dashboard response missing expected user profile metrics")
	}
}

// =============================================================================
// Password change: the current password can be guessed here, so it is limited
// =============================================================================

// signedInProfile is a signed-in user at /profile/password, over strict mocks.
type signedInProfile struct {
	adapter *HttpAdapter
	upuc    *portmock.UserProfileUseCaseMock
	userID  uuid.UUID
	cookie  string
}

func newSignedInProfile(t *testing.T) *signedInProfile {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, upuc, suc, tuc := buildLocalProfileTestAdapter(ctrl)
	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}
	p := &signedInProfile{adapter: adapter, upuc: upuc, userID: uuid.New(), cookie: "spz_session=opaque-secret"}

	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) { return tenant, nil })
	suc.BuildSessionCookieMock.Optional().Return(&port.CookieIntentResponse{CookieName: "spz_session"}, nil)
	suc.ResolveSessionMock.Optional().Set(func(_ context.Context, tID uuid.UUID, secret string) (*model.SSOSession, error) {
		if secret != "opaque-secret" {
			return nil, port.ErrSessionNotFound
		}
		return &model.SSOSession{ID: uuid.New(), TenantID: tID, UserProfileID: p.userID}, nil
	})
	upuc.GetUserProfileMock.Optional().Return(&model.UserProfile{ID: p.userID}, nil)
	return p
}

func (p *signedInProfile) changePassword(remote string) *httptest.ResponseRecorder {
	form := url.Values{"current_password": {"guess"}, "new_password": {"new-password-1"}, "confirm_password": {"new-password-1"}}
	req := httptest.NewRequest(http.MethodPost, "/profile/password", strings.NewReader(form.Encode()))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.Header.Set("Cookie", p.cookie)
	req.Header.Set("Sec-Fetch-Site", "same-origin") // the form of the profile page posted it
	req.Host = "test.com"
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	p.adapter.Router().ServeHTTP(rec, req)
	return rec
}

func TestChangePassword_GuessesAtTheCurrentPasswordAreLimited(t *testing.T) {
	p := newSignedInProfile(t)
	p.adapter.WithRateLimiter(memory.NewRateLimiter(portmock.NewMockClock(time.Now()), 0), tight())
	p.upuc.ChangeUserPasswordMock.Return(port.ErrInvalidCredentials)

	p.changePassword("203.0.113.7:1")
	p.changePassword("203.0.113.7:2")
	limited := p.changePassword("203.0.113.7:3")

	assert.Contains(t, limited.Body.String(), messageTooManyAttempts)
	assert.Equal(t, uint64(2), p.upuc.ChangeUserPasswordAfterCounter(), "the third guess never reached the comparison")
}

func TestChangePassword_WithoutLimitingEveryGuessIsTried(t *testing.T) {
	p := newSignedInProfile(t) // no limiter
	p.upuc.ChangeUserPasswordMock.Return(port.ErrInvalidCredentials)

	for range 6 {
		p.changePassword("203.0.113.7:1")
	}

	assert.Equal(t, uint64(6), p.upuc.ChangeUserPasswordAfterCounter())
}

func TestChangePassword_ABusyServerIsNotReportedAsAWrongPassword(t *testing.T) {
	p := newSignedInProfile(t)
	p.upuc.ChangeUserPasswordMock.Return(fmt.Errorf("user_profile_service: %w", port.ErrBusy))

	rec := p.changePassword("203.0.113.7:1")

	assert.Contains(t, rec.Body.String(), messageBusy)
}
