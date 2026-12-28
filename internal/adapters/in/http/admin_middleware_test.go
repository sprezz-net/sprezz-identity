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
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

const (
	testAdminHost       = "admin-domain.com"
	testAdminCookieName = "spz_session_" + model.AdminPartitionAliasName
	testAdminPartition  = int64(12)
)

type adminGuardFixture struct {
	adapter  *HttpAdapter
	storage  *portmock.StorageMock
	sso      *portmock.SSOSessionUseCaseMock
	tenantID uuid.UUID
	userID   uuid.UUID
	sessions liveSessions
}

// newAdminGuardFixture wires an adapter whose admin partition and cookie naming resolve normally.
func newAdminGuardFixture(t *testing.T) *adminGuardFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, _, tuc, storage, sso := buildLocalAdminTestAdapter(ctrl)

	tenantID := uuid.New()
	tenant := &model.Tenant{ID: tenantID, Domain: testAdminHost, Name: "Administrative Tenant", IsSystem: true, Scheme: "http", IsActive: true}
	tuc.ResolveTenantContextMock.Optional().Set(func(ctx context.Context, host string) (*model.Tenant, error) { return tenant, nil })

	storage.GetPartitionByAliasMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, alias string) (*model.Partition, error) {
		return &model.Partition{ID: testAdminPartition, TenantID: tID, AliasName: alias}, nil
	})
	sso.BuildSessionCookieMock.Optional().Set(func(ctx context.Context, cmd port.CookieIntentCommand) (*port.CookieIntentResponse, error) {
		return &port.CookieIntentResponse{CookieName: testAdminCookieName}, nil
	})
	f := &adminGuardFixture{adapter: adapter, storage: storage, sso: sso, tenantID: tenantID, userID: uuid.New()}
	f.sessions = stubSessions(sso)
	return f
}

// liveSessions maps a cookie value to the live session behind it. A value that is not in the table is not a session.
type liveSessions map[string]*model.SSOSession

// stubSessions makes ResolveSession answer from a table, like the domain does for stored sessions.
func stubSessions(sso *portmock.SSOSessionUseCaseMock) liveSessions {
	sessions := liveSessions{}
	sso.ResolveSessionMock.Optional().Set(func(ctx context.Context, tenantID uuid.UUID, value string) (*model.SSOSession, error) {
		if session, ok := sessions[value]; ok && session.TenantID == tenantID {
			return session, nil
		}
		return nil, port.ErrSessionNotFound
	})
	return sessions
}

func (f *adminGuardFixture) do(method, path string, configure func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = testAdminHost
	if configure != nil {
		configure(req)
	}
	rec := httptest.NewRecorder()
	f.adapter.Router().ServeHTTP(rec, req)
	return rec
}

func (f *adminGuardFixture) withCookie(value string) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: testAdminCookieName, Value: value}) }
}

// bearer registers a live administrative session for the fixture user and returns the cookie value that carries it.
func (f *adminGuardFixture) bearer() string {
	return f.sessionFor(f.userID, testAdminPartition)
}

// sessionFor registers a live session of a user in a partition and returns its cookie value.
func (f *adminGuardFixture) sessionFor(userID uuid.UUID, partitionID int64) string {
	value := "opaque-" + uuid.NewString()
	f.sessions[value] = &model.SSOSession{ID: uuid.New(), TenantID: f.tenantID, PartitionID: partitionID, UserProfileID: userID}
	return value
}

func (f *adminGuardFixture) stubProfile(profile *model.UserProfile, err error) {
	f.storage.GetUserProfileByIDAndPartitionAliasMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, alias string, id uuid.UUID) (*model.UserProfile, error) {
		return profile, err
	})
}

func (f *adminGuardFixture) activeProfile() *model.UserProfile {
	return &model.UserProfile{ID: f.userID, TenantID: f.tenantID, PartitionID: testAdminPartition, LifecycleState: model.LifecycleActivated}
}

func TestRequireAdminSession_ValidSessionReachesHandler(t *testing.T) {
	f := newAdminGuardFixture(t)
	f.stubProfile(f.activeProfile(), nil)

	rec := f.do(http.MethodGet, "/admin/applications/generate-secret", f.withCookie(f.bearer()))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestRequireAdminSession_InvalidCookies(t *testing.T) {
	tests := []struct {
		name   string
		cookie func(f *adminGuardFixture) string
	}{
		{name: "missing cookie", cookie: func(*adminGuardFixture) string { return "" }},
		{name: "handshake value", cookie: func(*adminGuardFixture) string { return fmt.Sprintf("handshake:%s", uuid.New()) }},
		{name: "garbage", cookie: func(*adminGuardFixture) string { return "nonsense" }},
		{name: "the old forgeable format", cookie: func(f *adminGuardFixture) string {
			return fmt.Sprintf("bearer:%s:%d", f.userID, testAdminPartition)
		}},
		{name: "a bare user id", cookie: func(f *adminGuardFixture) string { return f.userID.String() }},
		{name: "expired, signed out or revoked", cookie: func(*adminGuardFixture) string { return "opaque-" + uuid.NewString() }},
		{name: "session of another partition", cookie: func(f *adminGuardFixture) string { return f.sessionFor(f.userID, 99) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAdminGuardFixture(t)
			// HTMX requests make the outcome observable without starting a real OIDC handshake.
			rec := f.do(http.MethodGet, "/admin/users", func(r *http.Request) {
				r.Header.Set(model.HeaderHxRequest, "true")
				if value := tt.cookie(f); value != "" {
					f.withCookie(value)(r)
				}
			})

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Equal(t, port.RouteAdmin, rec.Header().Get(model.HeaderHxRedirect))
			assert.NotContains(t, rec.Body.String(), "<table", "no admin content may leak")
		})
	}
}

// A session of another tenant must not open this tenant's console, even with a valid secret.
func TestRequireAdminSession_SessionOfAnotherTenantIsRejected(t *testing.T) {
	f := newAdminGuardFixture(t)
	value := f.bearer()
	f.sessions[value].TenantID = uuid.New()

	rec := f.do(http.MethodGet, "/admin/users", func(r *http.Request) {
		r.Header.Set(model.HeaderHxRequest, "true")
		f.withCookie(value)(r)
	})

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestRequireAdminSession_UnknownUserIsRejected(t *testing.T) {
	f := newAdminGuardFixture(t)
	f.stubProfile(nil, port.ErrUserProfileNotFound)

	rec := f.do(http.MethodGet, "/admin/users", func(r *http.Request) {
		r.Header.Set(model.HeaderHxRequest, "true")
		f.withCookie(f.bearer())(r)
	})

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("Set-Cookie"), "Max-Age=0", "a stale cookie must be evicted")
}

func TestRequireAdminSession_BlockedAccountIsForbidden(t *testing.T) {
	f := newAdminGuardFixture(t)
	profile := f.activeProfile()
	profile.Blocked = true
	f.stubProfile(profile, nil)

	rec := f.do(http.MethodGet, "/admin/users", f.withCookie(f.bearer()))

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestRequireAdminSession_StorageFailureFailsClosed(t *testing.T) {
	f := newAdminGuardFixture(t)
	f.stubProfile(nil, fmt.Errorf("connection refused"))

	rec := f.do(http.MethodGet, "/admin/users", f.withCookie(f.bearer()))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "connection refused")
}

func TestRequireAdminSession_UnauthenticatedMutationsGet401(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			f := newAdminGuardFixture(t)

			rec := f.do(method, "/admin/applications/some-client", func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "same-origin") // a page of the console sent it: what is missing is the session
			})

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		})
	}
}

func TestRequireAdminSession_LogoutStaysPublic(t *testing.T) {
	f := newAdminGuardFixture(t)

	rec := f.do(http.MethodGet, "/admin/logout?state=abc", nil)

	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestRequireAdminSession_RejectsCrossSiteMutations(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{name: "cross-site fetch metadata", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: http.StatusForbidden},
		{name: "same-site sibling subdomain", headers: map[string]string{"Sec-Fetch-Site": "same-site"}, want: http.StatusForbidden},
		{name: "foreign origin", headers: map[string]string{"Origin": "https://evil.example"}, want: http.StatusForbidden},
		{name: "same-origin passes the origin check", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, want: http.StatusUnauthorized},
		{name: "own origin passes the origin check", headers: map[string]string{"Origin": "http://" + testAdminHost}, want: http.StatusUnauthorized},
		{name: "a request that says nothing about its origin is refused before the session is looked at", headers: nil, want: http.StatusForbidden},
		{name: "typed in the address bar is not a form post", headers: map[string]string{"Sec-Fetch-Site": "none"}, want: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAdminGuardFixture(t)

			// Without a session, same-origin requests fall through to 401 while cross-site ones are stopped earlier.
			rec := f.do(http.MethodPost, "/admin/applications/app-1/toggle-status", func(r *http.Request) {
				for k, v := range tt.headers {
					r.Header.Set(k, v)
				}
			})

			assert.Equal(t, tt.want, rec.Code)
		})
	}
}

func TestIsCrossSiteStateChange(t *testing.T) {
	tests := []struct {
		name   string
		method string
		header map[string]string
		want   bool
	}{
		{name: "GET is never a state change", method: http.MethodGet, header: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: false},
		{name: "no browser headers is refused: only a browser reaches these pages", method: http.MethodPost, want: true},
		{name: "fetch metadata wins over origin", method: http.MethodPost, header: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://evil.example"}, want: false},
		{name: "user initiated navigation is refused: a form post is never one", method: http.MethodPost, header: map[string]string{"Sec-Fetch-Site": "none"}, want: true},
		{name: "unparseable origin", method: http.MethodPost, header: map[string]string{"Origin": "://bad"}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/admin/x", nil)
			req.Host = testAdminHost
			for k, v := range tt.header {
				req.Header.Set(k, v)
			}
			assert.Equal(t, tt.want, isCrossSiteStateChange(req))
		})
	}
}
