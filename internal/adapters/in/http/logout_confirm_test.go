package http

import (
	"context"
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

// RP-Initiated Logout 1.0, section 2: the OP asks the End-User before it ends a session on the word of a request that
// does not prove the session is theirs. These tests drive the real router; the domain is a mock that records what it was
// told, so what the adapter decides to say is what is asserted.

type logoutConfirmFixture struct {
	adapter *HttpAdapter
	auth    *portmock.AuthUseCaseMock
	cmds    []port.LogoutRequestCommand
}

// newLogoutConfirmFixture is a tenant with a signed-in browser. The domain asks for confirmation unless the command says
// Confirmed, which is the rule the service implements; here only what the adapter passes on matters.
func newLogoutConfirmFixture(t *testing.T) *logoutConfirmFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, suc, _, _ := setupTestEnv(ctrl)
	tenantID := uuid.New()
	tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) {
		return &model.Tenant{ID: tenantID, Domain: "test.com", IsActive: true}, nil
	})
	suc.BuildSessionCookieMock.Set(func(context.Context, port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: "spz_session_default"}, nil
	})
	live := &model.SSOSession{ID: uuid.New(), TenantID: tenantID, UserProfileID: uuid.New()}
	suc.ResolveSessionMock.Set(func(_ context.Context, _ uuid.UUID, cookie string) (*model.SSOSession, error) {
		if cookie != "opaque-secret" {
			return nil, port.ErrSessionNotFound
		}
		return live, nil
	})
	f := &logoutConfirmFixture{adapter: adapter, auth: auth}
	auth.ProcessLogoutRequestMock.Set(func(_ context.Context, cmd port.LogoutRequestCommand) (*port.LogoutExecutionResult, error) {
		f.cmds = append(f.cmds, cmd)
		if !cmd.Confirmed {
			return &port.LogoutExecutionResult{ConfirmationRequired: true}, nil
		}
		return &port.LogoutExecutionResult{PostLogoutRedirectURI: "https://shop.example.com/bye", CookieName: "spz_session_default"}, nil
	})
	return f
}

func (f *logoutConfirmFixture) do(method, target string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, body)
	if form != nil {
		req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	}
	req.Header.Set("Cookie", "spz_session_default=opaque-secret")
	req.Host = "test.com"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.adapter.Router().ServeHTTP(rec, req)
	return rec
}

const logoutQuery = "?client_id=shop&post_logout_redirect_uri=https%3A%2F%2Fshop.example.com%2Fbye&state=xyz"

func TestLogoutConfirm_ALinkFromAnotherSiteIsAskedAboutAndNothingHappens(t *testing.T) {
	for _, path := range []string{port.RouteLogout, port.RouteWebLogout} {
		t.Run(path, func(t *testing.T) {
			f := newLogoutConfirmFixture(t)

			rec := f.do(http.MethodGet, path+logoutQuery, nil, map[string]string{"Sec-Fetch-Site": "cross-site"})

			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Contains(t, rec.Body.String(), "Sign out?")
			assert.Empty(t, rec.Header().Get("Set-Cookie"), "the cookie is not touched before the answer")
			assert.Empty(t, rec.Header().Get("Location"), "and the browser is not sent anywhere")
			require.Len(t, f.cmds, 1)
			assert.False(t, f.cmds[0].Confirmed)
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		})
	}
}

// A request that says nothing about where it came from is not taken for one of ours.
func TestLogoutConfirm_ARequestThatSaysNothingAboutItsOriginIsAskedAbout(t *testing.T) {
	f := newLogoutConfirmFixture(t)

	rec := f.do(http.MethodGet, port.RouteLogout+logoutQuery, nil, nil)

	assert.Contains(t, rec.Body.String(), "Sign out?")
	assert.False(t, f.cmds[0].Confirmed)
}

// The page carries the request over, so that the answer is the request that was made. It does so as hidden fields of an
// escaped form, never as markup.
func TestLogoutConfirm_TheQuestionCarriesTheRequestOver(t *testing.T) {
	f := newLogoutConfirmFixture(t)

	rec := f.do(http.MethodGet, port.RouteLogout+"?id_token_hint=h&client_id=shop&state=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil,
		map[string]string{"Sec-Fetch-Site": "cross-site"})

	body := rec.Body.String()
	assert.Contains(t, body, `method="post"`)
	assert.Contains(t, body, `action="/oauth/logout"`)
	assert.Contains(t, body, `name="confirm" value="yes"`)
	assert.Contains(t, body, `name="id_token_hint" value="h"`)
	assert.Contains(t, body, `name="client_id" value="shop"`)
	assert.NotContains(t, body, "<script>alert(1)", "a value is escaped, not written as markup")
	assert.NotContains(t, body, `name="post_logout_redirect_uri"`, "a parameter that was not sent is not invented")
}

func TestLogoutConfirm_TheAnswerYesFromOurOwnPageSignsOut(t *testing.T) {
	f := newLogoutConfirmFixture(t)

	rec := f.do(http.MethodPost, port.RouteLogout, url.Values{
		"confirm": {"yes"}, "client_id": {"shop"}, "post_logout_redirect_uri": {"https://shop.example.com/bye"}, "state": {"xyz"},
	}, map[string]string{"Sec-Fetch-Site": "same-origin"})

	require.Len(t, f.cmds, 1)
	cmd := f.cmds[0]
	assert.True(t, cmd.Confirmed)
	assert.Equal(t, "shop", cmd.ClientID)
	assert.Equal(t, "https://shop.example.com/bye", cmd.PostLogoutRedirectURI)
	assert.Equal(t, "xyz", cmd.State)
	assert.NotNil(t, cmd.ActiveSession)
	assert.Contains(t, rec.Header().Get("Set-Cookie"), "spz_session_default=;", "the cookie is cleared")
	assert.Equal(t, http.StatusOK, rec.Code, "a POST is answered by the page that navigates by script, not a redirect that form-action would refuse")
}

// The answer has to be the End-User's: a POST from another site, even one that says yes, is only a question again.
func TestLogoutConfirm_AYesPostedFromAnotherSiteIsOnlyAskedAbout(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"fetch metadata": {"Sec-Fetch-Site": "cross-site"},
		"origin":         {"Origin": "https://evil.example"},
		"nothing":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newLogoutConfirmFixture(t)

			rec := f.do(http.MethodPost, port.RouteLogout, url.Values{"confirm": {"yes"}}, headers)

			assert.Contains(t, rec.Body.String(), "Sign out?")
			assert.False(t, f.cmds[0].Confirmed)
			assert.Empty(t, rec.Header().Get("Set-Cookie"))
		})
	}
}

// A POST from our own page that does not say yes is not an answer either.
func TestLogoutConfirm_APostFromOurOwnPageWithoutYesIsOnlyAskedAbout(t *testing.T) {
	f := newLogoutConfirmFixture(t)

	rec := f.do(http.MethodPost, port.RouteLogout, url.Values{"client_id": {"shop"}}, map[string]string{"Sec-Fetch-Site": "same-origin"})

	assert.Contains(t, rec.Body.String(), "Sign out?")
	assert.False(t, f.cmds[0].Confirmed)
}

// The sign-out link of the profile page is a navigation of our own, so the user who clicked it is not asked twice.
func TestLogoutConfirm_TheLinkOfOurOwnProfilePageSignsOutAtOnce(t *testing.T) {
	f := newLogoutConfirmFixture(t)

	rec := f.do(http.MethodGet, port.RouteWebLogout, nil, map[string]string{"Sec-Fetch-Site": "same-origin"})

	assert.True(t, f.cmds[0].Confirmed)
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://shop.example.com/bye", rec.Header().Get("Location"))
}

// Both the query string and the form body are read, so an RP that posts its request is understood.
func TestLogoutConfirm_APostedRequestIsReadLikeAQuery(t *testing.T) {
	f := newLogoutConfirmFixture(t)

	f.do(http.MethodPost, port.RouteLogout, url.Values{"id_token_hint": {"h"}, "client_id": {"shop"}}, map[string]string{"Sec-Fetch-Site": "cross-site"})

	assert.Equal(t, "h", f.cmds[0].IDTokenHint)
	assert.Equal(t, "shop", f.cmds[0].ClientID)
}

// The confirmation form posts to this site only, which the policy of every page already says.
func TestLogoutConfirm_TheFormMayPostOnlyToThisSite(t *testing.T) {
	assert.Contains(t, buildCSP("n", port.RouteLogout), "form-action 'self'")
}
