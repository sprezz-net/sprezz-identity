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

// signedInProfile is a signed-in user of the profile pages, over strict mocks. The password change is limited because the
// current password can be guessed there.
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

// get and post call a page of the profile as the signed-in user, or as a visitor with no session when cookie is empty.
func (p *signedInProfile) call(method, path string, form url.Values, cookie string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin") // a page of the profile made the request
	req.Host = "test.com"
	rec := httptest.NewRecorder()
	p.adapter.Router().ServeHTTP(rec, req)
	return rec
}

func (p *signedInProfile) stubDashboard(name string) {
	p.upuc.GetUserProfileDashboardMock.Optional().Return(&port.GetUserProfileDashboardResponse{
		UserProfile: model.UserProfile{ID: p.userID, Name: name, Email: "alice@example.com", PreferredUsername: "alice"},
		Identities:  []model.UserIdentity{}, Providers: []model.IdentityProvider{}, HasPasswordIDP: true,
	}, nil)
}

// A visitor with no session is sent to the landing page, from every page of the profile.
func TestProfile_AVisitorWithoutASessionIsSentToTheLandingPageFromEveryPage(t *testing.T) {
	p := newSignedInProfile(t)
	form := url.Values{"new_name": {"x"}}

	for name, call := range map[string]func() *httptest.ResponseRecorder{
		"dashboard":       func() *httptest.ResponseRecorder { return p.call(http.MethodGet, "/profile", nil, "") },
		"password form":   func() *httptest.ResponseRecorder { return p.call(http.MethodGet, "/profile/password", nil, "") },
		"password submit": func() *httptest.ResponseRecorder { return p.call(http.MethodPost, "/profile/password", form, "") },
		"email form":      func() *httptest.ResponseRecorder { return p.call(http.MethodGet, "/profile/email", nil, "") },
		"email submit":    func() *httptest.ResponseRecorder { return p.call(http.MethodPost, "/profile/email", form, "") },
		"name form":       func() *httptest.ResponseRecorder { return p.call(http.MethodGet, "/profile/name", nil, "") },
		"name submit":     func() *httptest.ResponseRecorder { return p.call(http.MethodPost, "/profile/name", form, "") },
	} {
		t.Run(name, func(t *testing.T) {
			rec := call()
			assert.Equal(t, http.StatusSeeOther, rec.Code)
			assert.Equal(t, port.RouteRoot, rec.Header().Get("Location"))
		})
	}

	t.Run("decoupling is answered for htmx, which cannot follow a 303", func(t *testing.T) {
		rec := p.call(http.MethodDelete, "/profile/identities/"+uuid.NewString(), nil, "")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, port.RouteRoot, rec.Header().Get(model.HeaderHxRedirect))
	})
}

// The three forms start from what the profile holds now, and the three changes end on the refreshed dashboard.
func TestProfile_EachChangeShowsItsFormAndEndsOnTheRefreshedDashboard(t *testing.T) {
	p := newSignedInProfile(t)
	p.upuc.GetUserProfileMock.Optional().Return(&model.UserProfile{ID: p.userID, Name: "Alice", Email: "alice@example.com"}, nil)
	p.stubDashboard("Alicia")

	t.Run("the forms", func(t *testing.T) {
		assert.Contains(t, p.call(http.MethodGet, "/profile/password", nil, p.cookie).Body.String(), `name="current_password"`)
		email := p.call(http.MethodGet, "/profile/email", nil, p.cookie).Body.String()
		assert.Contains(t, email, `name="new_email"`)
		assert.Contains(t, email, "alice@example.com", "the form starts from the address the profile holds")
		name := p.call(http.MethodGet, "/profile/name", nil, p.cookie).Body.String()
		assert.Contains(t, name, `name="new_name"`)
		assert.Contains(t, name, "Alice")
	})

	for name, c := range map[string]struct {
		path    string
		form    url.Values
		mock    func()
		message string
	}{
		"password": {"/profile/password", url.Values{"current_password": {"old"}, "new_password": {"new-password-1"}, "confirm_password": {"new-password-1"}},
			func() { p.upuc.ChangeUserPasswordMock.Optional().Return(nil) }, "Password credentials successfully updated."},
		"email": {"/profile/email", url.Values{"new_email": {"a@b.example"}, "confirm_email": {"a@b.example"}, "current_password": {"pw"}},
			func() { p.upuc.ChangeUserEmailMock.Optional().Return(nil) }, "Email address successfully updated."},
		"name": {"/profile/name", url.Values{"new_name": {"Alicia"}},
			func() { p.upuc.ChangeUserNameMock.Optional().Return(nil) }, "Display name successfully updated."},
	} {
		t.Run(name+" changed", func(t *testing.T) {
			c.mock()
			rec := p.call(http.MethodPost, c.path, c.form, p.cookie)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, port.RouteWebProfile, rec.Header().Get(model.HeaderHxPushUrl), "the dashboard address goes into the history")
			assert.Contains(t, rec.Body.String(), c.message)
			assert.Contains(t, rec.Body.String(), "Alicia", "and the dashboard is the refreshed one")
		})
	}
}

// What goes wrong in a form is shown in that form, against the field that caused it, and nothing is changed.
func TestProfile_AFormThatIsRefusedShowsWhyAndKeepsWhatWasTyped(t *testing.T) {
	p := newSignedInProfile(t)
	p.upuc.GetUserProfileMock.Optional().Return(&model.UserProfile{ID: p.userID, Name: "Alice", Email: "alice@example.com"}, nil)
	fieldError := func(field, message string) error {
		v := port.NewValidationError()
		v.Add(field, message)
		return v
	}

	t.Run("the two new passwords differ", func(t *testing.T) {
		rec := p.call(http.MethodPost, "/profile/password", url.Values{"new_password": {"a"}, "confirm_password": {"b"}}, p.cookie)
		assert.Equal(t, http.StatusOK, rec.Code, "a form answers 200 and swaps itself (8.4.1)")
		assert.Contains(t, rec.Body.String(), "do not match")
		assert.Equal(t, uint64(0), p.upuc.ChangeUserPasswordAfterCounter(), "the use case was never asked")
	})
	t.Run("the new addresses differ", func(t *testing.T) {
		rec := p.call(http.MethodPost, "/profile/email", url.Values{"new_email": {"a@x.example"}, "confirm_email": {"b@x.example"}}, p.cookie)
		assert.Contains(t, rec.Body.String(), "do not match")
		assert.Contains(t, rec.Body.String(), "a@x.example", "what was typed is kept")
		assert.Equal(t, uint64(0), p.upuc.ChangeUserEmailAfterCounter())
	})
	t.Run("the use case refuses a field", func(t *testing.T) {
		p.upuc.ChangeUserEmailMock.Return(fieldError("current_password", "the password is not right"))
		rec := p.call(http.MethodPost, "/profile/email", url.Values{"new_email": {"a@x.example"}, "confirm_email": {"a@x.example"}, "current_password": {"bad"}}, p.cookie)
		assert.Contains(t, rec.Body.String(), "the password is not right")
	})
	t.Run("the use case fails without naming a field", func(t *testing.T) {
		p.upuc.ChangeUserNameMock.Return(errors.New("the store is down"))
		rec := p.call(http.MethodPost, "/profile/name", url.Values{"new_name": {"Bob"}}, p.cookie)
		assert.Contains(t, rec.Body.String(), "the store is down", "it goes into the form as a general message")
		assert.Contains(t, rec.Body.String(), "Bob")
	})
	t.Run("the dashboard cannot be loaded after a change", func(t *testing.T) {
		p.upuc.ChangeUserNameMock.Return(nil)
		p.upuc.GetUserProfileDashboardMock.Return(nil, errors.New("cannot read the profile"))
		rec := p.call(http.MethodPost, "/profile/name", url.Values{"new_name": {"Bob"}}, p.cookie)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "cannot read the profile")
	})
}

// The sign-out link of the page goes to the sign-out of the console when the browser holds a console session, and the
// cookie of that session carries the __Host- prefix outside the local profile.
func TestProfile_TheSignOutLinkFollowsTheSessionTheBrowserHolds(t *testing.T) {
	p := newSignedInProfile(t)
	p.stubDashboard("Alice")

	for name, c := range map[string]struct{ cookie, link string }{
		"a plain session":                 {p.cookie, port.RouteWebLogout},
		"a console session":               {p.cookie + "; spz_session_sprezz_admin=x", port.RouteAdmin + port.RouteAdminLogout},
		"a console session in production": {p.cookie + "; __Host-spz_session_sprezz_admin=x", port.RouteAdmin + port.RouteAdminLogout},
		"another partition's cookie":      {p.cookie + "; spz_session_other=x", port.RouteWebLogout},
	} {
		t.Run(name, func(t *testing.T) {
			body := p.call(http.MethodGet, "/profile?success=Saved&error=Nope", nil, c.cookie).Body.String()
			assert.Contains(t, body, `href="`+c.link+`"`)
			assert.Contains(t, body, "Saved", "the flash message of the redirect is shown")
			assert.Contains(t, body, "Nope")
		})
	}

}

// A refusal to decouple is shown on the dashboard: an inline script would not run, since htmx is configured not to run
// scripts and the content security policy allows none.
func TestProfile_DecouplingEndsOnTheProfileOrShowsWhyItWasRefused(t *testing.T) {
	p := newSignedInProfile(t)
	p.stubDashboard("Alice")
	provider := uuid.New()

	t.Run("it goes through", func(t *testing.T) {
		p.upuc.DecoupleUserIdentityMock.Return(nil)
		rec := p.call(http.MethodDelete, "/profile/identities/"+provider.String(), nil, p.cookie)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, port.RouteWebProfile, rec.Header().Get(model.HeaderHxRedirect))
	})
	t.Run("the use case refuses", func(t *testing.T) {
		p.upuc.DecoupleUserIdentityMock.Return(errors.New("a profile must keep at least one link"))
		rec := p.call(http.MethodDelete, "/profile/identities/"+provider.String(), nil, p.cookie)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "a profile must keep at least one link")
		assert.NotContains(t, rec.Body.String(), "<script>alert", "no inline script")
		assert.Empty(t, rec.Header().Get(model.HeaderHxRedirect))
	})
	t.Run("the provider id is not an id", func(t *testing.T) {
		rec := p.call(http.MethodDelete, "/profile/identities/not-an-id", nil, p.cookie)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "Invalid identity provider identifier")
		assert.NotContains(t, rec.Body.String(), "<script>alert")
	})
	t.Run("the message is escaped", func(t *testing.T) {
		p.upuc.DecoupleUserIdentityMock.Return(errors.New(`<img src=x onerror=alert(1)>`))
		body := p.call(http.MethodDelete, "/profile/identities/"+provider.String(), nil, p.cookie).Body.String()
		assert.NotContains(t, body, "<img src=x", "an error text never reaches the page as markup")
	})
}
