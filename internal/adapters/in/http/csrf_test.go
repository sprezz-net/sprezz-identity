package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/assets"

	"github.com/go-chi/chi/v5"
	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

// The public pages change state with POST and DELETE. A page of another site must not be able to make the browser send
// them, whatever the cookies do: SameSite=Lax is one layer, and this is the second.

func TestCSRFGuard_WhatCountsAsCrossSite(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		headers map[string]string
		want    bool
	}{
		{"cross-site fetch", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"same-site is another origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-site"}, true},
		{"same origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"typed in by the user", http.MethodPost, map[string]string{"Sec-Fetch-Site": "none"}, false},
		{"foreign origin, no fetch metadata", http.MethodPost, map[string]string{"Origin": "https://evil.example"}, true},
		{"null origin", http.MethodPost, map[string]string{"Origin": "null"}, true},
		{"own origin, no fetch metadata", http.MethodPost, map[string]string{"Origin": "https://test.com"}, false},
		{"fetch metadata wins over a matching origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://test.com"}, true},
		{"no headers at all is a client that is not a browser", http.MethodPost, nil, false},
		{"delete is a state change", http.MethodDelete, map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"a read is never refused", http.MethodGet, map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/x", nil)
			req.Host = "test.com"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			assert.Equal(t, tc.want, isCrossSiteStateChange(req))
		})
	}
}

// isSameOriginRequest is strict where the guard is lenient: it is the question "did one of our own pages send this".
func TestIsSameOriginRequest(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"same origin", map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		{"cross-site", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		{"typed in the address bar", map[string]string{"Sec-Fetch-Site": "none"}, false},
		{"own origin without fetch metadata", map[string]string{"Origin": "https://test.com"}, true},
		{"foreign origin", map[string]string{"Origin": "https://evil.example"}, false},
		{"null origin", map[string]string{"Origin": "null"}, false},
		{"says nothing", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Host = "test.com"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			assert.Equal(t, tc.want, isSameOriginRequest(req))
		})
	}
}

// publicStateChanges are the routes of the public pages that change state.
func publicStateChanges() []struct{ method, path string } {
	return []struct{ method, path string }{
		{http.MethodPost, port.RouteWebLogin},
		{http.MethodPost, port.RouteWebSignUp},
		{http.MethodPost, port.RouteWebProfile + port.RouteWebProfilePassword},
		{http.MethodPost, port.RouteWebProfile + port.RouteWebProfileEmail},
		{http.MethodPost, port.RouteWebProfile + port.RouteWebProfileName},
		{http.MethodDelete, port.RouteWebProfile + port.RouteWebProfileIdentities + "/" + uuid.NewString()},
	}
}

func TestPublicPages_RefuseStateChangesFromAnotherSite(t *testing.T) {
	for _, route := range publicStateChanges() {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			ctrl := minimock.NewController(t)
			adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
			tuc.ResolveTenantContextMock.Set(func(context.Context, string) (*model.Tenant, error) {
				return &model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil
			})

			for name, headers := range map[string]map[string]string{
				"fetch metadata": {"Sec-Fetch-Site": "cross-site"},
				"origin":         {"Origin": "https://evil.example"},
			} {
				req := httptest.NewRequest(route.method, route.path, strings.NewReader(url.Values{"x": {"y"}}.Encode()))
				req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
				req.Header.Set("Cookie", "spz_session_default=secret")
				req.Host = "test.com"
				for k, v := range headers {
					req.Header.Set(k, v)
				}
				rec := httptest.NewRecorder()

				adapter.Router().ServeHTTP(rec, req)

				assert.Equal(t, http.StatusForbidden, rec.Code, name)
				assert.Contains(t, rec.Body.String(), messageCrossSite, name)
				assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"), name)
			}
		})
	}
}

// guardedByCrossSiteCheck is whether the middlewares of a route include rejectCrossSite.
func guardedByCrossSiteCheck(middlewares []func(http.Handler) http.Handler) bool {
	want := reflect.ValueOf(rejectCrossSite).Pointer()
	for _, mw := range middlewares {
		if reflect.ValueOf(mw).Pointer() == want {
			return true
		}
	}
	return false
}

// exemptFromCrossSiteCheck are the state-changing routes that other sites are meant to call, or that guard themselves
// another way. Adding a route here is a decision, and a state-changing route that is in neither place fails the test.
var exemptFromCrossSiteCheck = map[string]string{
	port.RouteToken:      "called by clients, authenticated by client credentials",
	port.RouteIntrospect: "called by resource servers, authenticated by client credentials",
	port.RouteRevoke:     "called by clients, authenticated by client credentials",
	port.RoutePAR:        "called by clients, authenticated by client credentials",
	port.RouteRegister:   "dynamic client registration, called by clients",
	port.RouteUserInfo:   "called with a bearer token",
	port.RouteAuthorize:  "an RP may post an authorization request (OIDC Core 3.1.2.1)",
	port.RouteLogout:     "an RP may post an end-session request; the End-User is asked (RP-Initiated Logout 1.0, section 2)",
	port.RouteWebLogout:  "the same endpoint under its web path",
	assets.Prefix + "*":  "static files: the handler only reads",
}

// Every route of the public pages that changes state is behind the check, apart from the named exemptions. The admin
// console has its own guard (requireAdminSession), which is tested with it.
func TestPublicPages_EveryStateChangingRouteIsGuardedOrExempt(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, _, _, _, _, _ := setupTestEnv(ctrl)
	seen := map[string]bool{}
	guarded := 0

	err := chi.Walk(adapter.router, func(method, route string, _ http.Handler, middlewares ...func(http.Handler) http.Handler) error {
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return nil
		}
		if route == port.RouteAdmin || strings.HasPrefix(route, port.RouteAdmin+"/") {
			return nil
		}
		seen[route] = true
		if _, exempt := exemptFromCrossSiteCheck[route]; exempt {
			assert.False(t, guardedByCrossSiteCheck(middlewares), "%s %s is exempt, so it should not be guarded", method, route)
			return nil
		}
		assert.True(t, guardedByCrossSiteCheck(middlewares), "%s %s changes state and is neither guarded nor exempt", method, route)
		guarded++
		return nil
	})
	assert.NoError(t, err)
	assert.GreaterOrEqual(t, guarded, 6, "login, sign-up and the profile forms are guarded")
	for route := range exemptFromCrossSiteCheck {
		assert.True(t, seen[route], "%s is listed as exempt but is not a state-changing route", route)
	}
}
