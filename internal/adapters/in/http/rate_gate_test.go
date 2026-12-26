package http

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Rate gate: what is counted, for whom, and what the refused are told
// =============================================================================

// tight is a policy with room for two of everything, so a test reaches the limit quickly.
func tight() port.RateLimitPolicy {
	two := port.RateRule{Requests: 2, Window: time.Hour}
	return port.RateLimitPolicy{
		Enabled: true, Login: two, LoginAccount: two, Signup: two, Register: two,
		ClientAuthFailure: two, SessionStart: two, Password: two, Oversized: two, UnknownHost: two,
	}
}

// trusting is a set of trusted proxies, from networks written as text.
func trusting(cidrs ...string) *proxyTrust {
	p := newProxyTrust()
	networks := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		networks = append(networks, netip.MustParsePrefix(c))
	}
	p.set(networks)
	return p
}

func gateWith(policy port.RateLimitPolicy) (*rateGate, *portmock.MockClock) {
	clock := portmock.NewMockClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	g := newRateGate()
	g.configure(memory.NewRateLimiter(clock, 0), policy)
	return g, clock
}

// A gate that was never configured, and one that is switched off, count nothing and refuse nothing.
func TestRateGate_WithoutALimiterEverythingPasses(t *testing.T) {
	off := tight()
	off.Enabled = false
	disabled, _ := gateWith(off)

	for _, g := range []*rateGate{nil, newRateGate(), disabled} {
		for range 50 {
			ok, _ := g.count(t.Context(), "x", "k", port.RateRule{Requests: 1, Window: time.Hour})
			assert.True(t, ok)
		}
	}
}

func TestRateGate_KeysAreLowerCasedAndBounded(t *testing.T) {
	assert.Equal(t, keyOf("login", "T", "Alice"), keyOf("LOGIN", "t", "ALICE"), "Alice and alice are one account")
	long := keyOf("login", strings.Repeat("a", 5000))
	assert.Less(t, len(long), 200, "a hostile value cannot become a large key")
}

func TestRateGate_RetryAfterIsWholeSecondsAndAtLeastOne(t *testing.T) {
	assert.Equal(t, "1", retryAfterHeader(0))
	assert.Equal(t, "1", retryAfterHeader(200*time.Millisecond))
	assert.Equal(t, "13", retryAfterHeader(12100*time.Millisecond))
}

// -----------------------------------------------------------------------------
// Dynamic client registration: every request by address
// -----------------------------------------------------------------------------

func TestRateGate_RegistrationIsLimitedPerAddress(t *testing.T) {
	g, _ := gateWith(tight())
	reached := 0
	h := g.limitJSON("register", func(p port.RateLimitPolicy) port.RateRule { return p.Register })(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached++; w.WriteHeader(http.StatusCreated) }))
	call := func(remote string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	assert.Equal(t, http.StatusCreated, call("203.0.113.7:1").Code)
	assert.Equal(t, http.StatusCreated, call("203.0.113.7:2").Code, "the port does not matter, the address does")
	refused := call("203.0.113.7:3")

	assert.Equal(t, http.StatusTooManyRequests, refused.Code)
	assert.NotEmpty(t, refused.Header().Get("Retry-After"))
	assert.Contains(t, refused.Body.String(), "too_many_requests")
	assert.Equal(t, 2, reached, "a refused request never reaches the handler")
	assert.Equal(t, http.StatusCreated, call("203.0.113.8:1").Code, "another address has its own budget")
}

// -----------------------------------------------------------------------------
// Session start: only a request without a session cookie is counted
// -----------------------------------------------------------------------------

func TestRateGate_OnlyRequestsWithoutACookieStartSessions(t *testing.T) {
	g, _ := gateWith(tight())
	h := g.sessionStartGuard()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	call := func(cookie bool) int {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = "203.0.113.7:1"
		if cookie {
			req.AddCookie(&http.Cookie{Name: "spz_session_default", Value: "x"})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	for range 20 {
		require.Equal(t, http.StatusOK, call(true), "a browser that has a session is never held up")
	}
	assert.Equal(t, http.StatusOK, call(false))
	assert.Equal(t, http.StatusOK, call(false))
	assert.Equal(t, http.StatusTooManyRequests, call(false), "the third cookie-less request would store a third session")
	assert.Equal(t, http.StatusOK, call(true), "and the browser with a session still gets through")
}
