package http

import (
	"context"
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

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The host of a request is the one input that chooses the tenant, which is the isolation boundary of the server. These
// tests drive the real router with a tenant lookup that records what it was asked, so what the middleware does with the
// host is what is asserted.

type hostFixture struct {
	adapter *HttpAdapter
	asked   []string
	known   map[string]*model.Tenant
	failure error
}

func newHostFixture(t *testing.T) *hostFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, suc, _, _ := setupTestEnv(ctrl)
	// What a known tenant is served with is not what these tests are about: anything may be asked of the domain.
	auth.ProcessDiscoveryMetadataMock.Optional().Return(&port.DiscoveryResponse{}, nil)
	suc.ResolveDirectFlowSessionMock.Optional().Return(nil, port.ErrSessionNotFound)
	suc.StartFlowMock.Optional().Return(&port.StartedFlow{Session: model.SSOSession{ID: uuid.New(), State: model.SSOSessionPending}}, nil)
	suc.BuildSessionCookieMock.Optional().Return(&port.CookieIntentResponse{CookieName: "spz_session_default"}, nil)
	f := &hostFixture{adapter: adapter, known: map[string]*model.Tenant{}}
	f.known["id.example.com"] = &model.Tenant{ID: uuid.New(), Domain: "id.example.com", IsActive: true}
	f.known["off.example.com"] = &model.Tenant{ID: uuid.New(), Domain: "off.example.com", IsActive: false}
	tuc.ResolveTenantContextMock.Optional().Set(func(_ context.Context, host string) (*model.Tenant, error) {
		f.asked = append(f.asked, host)
		if f.failure != nil {
			return nil, f.failure
		}
		tenant, ok := f.known[host]
		if !ok {
			return nil, fmt.Errorf("tenant_service: domain %s not bootstrapped: %w", host, port.ErrTenantNotFound)
		}
		if !tenant.IsActive {
			return nil, fmt.Errorf("tenant_service: domain %s: %w", host, port.ErrTenantInactive)
		}
		return tenant, nil
	})
	return f
}

func (f *hostFixture) get(host, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	req.RemoteAddr = "203.0.113.7:4000"
	rec := httptest.NewRecorder()
	f.adapter.Router().ServeHTTP(rec, req)
	return rec
}

const discoveryPath = "/.well-known/openid-configuration"

// The usual spellings of one name reach one tenant, and the lookup only ever sees the stored form.
func TestHostGate_TheLookupSeesTheNormalisedHost(t *testing.T) {
	for _, host := range []string{"id.example.com", "ID.Example.COM", "id.example.com.", "Id.Example.Com."} {
		t.Run(host, func(t *testing.T) {
			f := newHostFixture(t)

			f.get(host, discoveryPath)

			require.Equal(t, []string{"id.example.com"}, f.asked)
		})
	}
}

// What is not a host name never reaches the lookup, however it is written.
func TestHostGate_ANonHostIsRefusedBeforeTheLookup(t *testing.T) {
	for name, host := range map[string]string{
		"a list, as a proxy chain writes it": "id.example.com,evil.example",
		"credentials":                        "user@id.example.com",
		"a path":                             "id.example.com/x",
		"a space":                            "id example.com",
		"a bad port":                         "id.example.com:99999",
		"an empty label":                     "id..example.com",
		"too long":                           strings.Repeat("a", 300) + ".com",
		"nothing":                            "",
		"an IPv6 literal":                    "[::1]:8100",
	} {
		t.Run(name, func(t *testing.T) {
			f := newHostFixture(t)

			rec := f.get(host, discoveryPath)

			assert.Equal(t, http.StatusNotFound, rec.Code)
			assert.Empty(t, f.asked, "the tenant is not looked up for something that is not a host")
		})
	}
}

// A name nobody has, a name that is not a host, and no host at all are told the same thing, and it echoes nothing.
func TestHostGate_EveryRefusalIsTheSameAndEchoesNothing(t *testing.T) {
	f := newHostFixture(t)
	hostile := "evil-" + uuid.NewString() + ".example.org"

	unknown := f.get(hostile, discoveryPath)
	notAHost := f.get("a b,"+hostile, discoveryPath)

	assert.Equal(t, http.StatusNotFound, unknown.Code)
	assert.Equal(t, unknown.Code, notAHost.Code)
	assert.Equal(t, unknown.Body.String(), notAHost.Body.String(), "a name that does not exist and one that is not a name are not told apart")
	assert.NotContains(t, unknown.Body.String(), hostile, "what was sent is not echoed")
	assert.NotContains(t, unknown.Body.String(), "tenant_service", "no internal name is given away")
	assert.NotContains(t, unknown.Body.String(), "not bootstrapped")
	assert.Equal(t, "no-store", unknown.Header().Get("Cache-Control"))
}

func TestHostGate_APageIsAnsweredWithAPageAndAnEndpointWithJSON(t *testing.T) {
	f := newHostFixture(t)

	page := f.get("nobody.example.org", "/login")
	api := f.get("nobody.example.org", port.RouteUserInfo)
	wellKnown := f.get("nobody.example.org", discoveryPath)

	assert.Equal(t, model.ContentTypeHTML, page.Header().Get(model.HeaderContentType))
	assert.Contains(t, page.Body.String(), messageUnknownHost)
	assert.Equal(t, model.ContentTypeJSON, api.Header().Get(model.HeaderContentType))
	assert.Equal(t, model.ContentTypeJSON, wellKnown.Header().Get(model.HeaderContentType))
}

// An inactive tenant keeps its own answer: it exists, an administrator switched it off.
func TestHostGate_AnInactiveTenantIsStillForbidden(t *testing.T) {
	f := newHostFixture(t)

	rec := f.get("off.example.com", discoveryPath)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// A broken lookup is not "no such tenant": it is the server, and it says nothing about the host.
func TestHostGate_AFailingLookupIsNotTakenForAnUnknownHost(t *testing.T) {
	f := newHostFixture(t)
	f.failure = errors.New("pq: connection refused to 10.0.0.5")

	rec := f.get("id.example.com", discoveryPath)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.NotContains(t, rec.Body.String(), "10.0.0.5")
	assert.NotContains(t, rec.Body.String(), "pq:")
}

func TestHostGate_AKnownTenantIsServed(t *testing.T) {
	f := newHostFixture(t)

	rec := f.get("id.example.com", discoveryPath)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), messageUnknownHost)
}

// Asking for hosts that do not exist is how tenants are guessed. It is counted per address, and past the rule the answer
// is 429 and the lookup is not made.
func TestHostGate_GuessingHostsIsLimitedPerAddress(t *testing.T) {
	f := newHostFixture(t)
	clock := portmock.NewMockClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	f.adapter.WithRateLimiter(memory.NewRateLimiter(clock, 0), tight())

	from := func(remote, host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, discoveryPath, nil)
		req.Host, req.RemoteAddr = host, remote
		rec := httptest.NewRecorder()
		f.adapter.Router().ServeHTTP(rec, req)
		return rec
	}

	assert.Equal(t, http.StatusNotFound, from("203.0.113.7:1", "a.example.org").Code)
	assert.Equal(t, http.StatusNotFound, from("203.0.113.7:2", "b.example.org").Code)
	limited := from("203.0.113.7:3", "c.example.org")
	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.NotEmpty(t, limited.Header().Get("Retry-After"))
	assert.Equal(t, http.StatusNotFound, from("198.51.100.1:1", "a.example.org").Code, "another address has its own count")
}

// Only a miss is counted: a client that asks for a real tenant as often as it likes is never held up by this.
func TestHostGate_ARealTenantIsNeverCounted(t *testing.T) {
	f := newHostFixture(t)
	clock := portmock.NewMockClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	f.adapter.WithRateLimiter(memory.NewRateLimiter(clock, 0), tight())

	for range 20 {
		assert.NotEqual(t, http.StatusTooManyRequests, f.get("id.example.com", discoveryPath).Code)
	}
}

func TestHostGate_AHostIsCutShortInTheLog(t *testing.T) {
	assert.Equal(t, "abc", shortened("abc"))
	long := shortened(strings.Repeat("a", 500))
	assert.LessOrEqual(t, len(long), maxLoggedHost+3)
	assert.True(t, strings.HasSuffix(long, "..."))
	assert.NotContains(t, shortened("bad\xff\xfehost"), "\xff", "bytes that are not text are not written to the log")
}
