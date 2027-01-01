package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// endpointPolicy limits the three endpoints of a client to two calls, and nothing else.
func endpointPolicy() port.RateLimitPolicy {
	two := port.RateRule{Requests: 2, Window: time.Hour}
	return port.RateLimitPolicy{Enabled: true, Introspect: two, Revoke: two, UserInfo: two}
}

// asClient is a request that the perimeter let through as this client of this tenant, from this address.
func asClient(tenant uuid.UUID, clientID, remote string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", nil)
	req.RemoteAddr = remote
	ctx := context.WithValue(req.Context(), TenantIDContextKey, tenant)
	if clientID != "" {
		ctx = context.WithValue(ctx, ClientIDContextKey, clientID)
	}
	return req.WithContext(ctx)
}

type clientLimitFixture struct {
	gate    *rateGate
	sink    *sinkOfEvents
	reached int
	handler http.Handler
}

func newClientLimitFixture(t *testing.T, name string, pick func(port.RateLimitPolicy) port.RateRule) *clientLimitFixture {
	t.Helper()
	g, _ := gateWith(endpointPolicy())
	f := &clientLimitFixture{gate: g, sink: &sinkOfEvents{}}
	g.audit = f.sink
	f.handler = g.limitClient(name, pick)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.reached++
		w.WriteHeader(http.StatusOK)
	}))
	return f
}

func (f *clientLimitFixture) call(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func introspectRule(p port.RateLimitPolicy) port.RateRule { return p.Introspect }

// A client is counted by who it is and not by where it calls from: a resource server is one client behind one gateway, and many
// clients can share an address. Past its rule it gets a 429 with Retry-After, and the handler is never reached.
func TestLimitClient_IsCountedPerClientAndNotPerAddress(t *testing.T) {
	f := newClientLimitFixture(t, "introspect", introspectRule)
	tenant := uuid.New()

	assert.Equal(t, http.StatusOK, f.call(asClient(tenant, "rs-1", "203.0.113.7:1")).Code)
	assert.Equal(t, http.StatusOK, f.call(asClient(tenant, "rs-1", "198.51.100.9:2")).Code, "another address of the same client is the same budget")
	refused := f.call(asClient(tenant, "rs-1", "203.0.113.7:3"))

	assert.Equal(t, http.StatusTooManyRequests, refused.Code)
	assert.NotEmpty(t, refused.Header().Get("Retry-After"))
	assert.Contains(t, refused.Body.String(), "too_many_requests")
	assert.Equal(t, 2, f.reached, "a refused call never reaches the handler")

	assert.Equal(t, http.StatusOK, f.call(asClient(tenant, "rs-2", "203.0.113.7:4")).Code, "another client behind the same address has its own budget")
}

func TestLimitClient_TheSameClientIDOfAnotherTenantIsAnotherBudget(t *testing.T) {
	f := newClientLimitFixture(t, "introspect", introspectRule)
	a, b := uuid.New(), uuid.New()
	f.call(asClient(a, "rs-1", "203.0.113.7:1"))
	f.call(asClient(a, "rs-1", "203.0.113.7:2"))
	require.Equal(t, http.StatusTooManyRequests, f.call(asClient(a, "rs-1", "203.0.113.7:3")).Code)

	assert.Equal(t, http.StatusOK, f.call(asClient(b, "rs-1", "203.0.113.7:4")).Code)
}

// Introspection and revocation are counted apart: a client that revokes a lot can still be told about its tokens.
func TestLimitClient_EachEndpointHasItsOwnCounter(t *testing.T) {
	g, _ := gateWith(endpointPolicy())
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	introspect := g.limitClient("introspect", introspectRule)(ok)
	revoke := g.limitClient("revoke", func(p port.RateLimitPolicy) port.RateRule { return p.Revoke })(ok)
	tenant := uuid.New()
	call := func(h http.Handler) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asClient(tenant, "rs-1", "203.0.113.7:1"))
		return rec.Code
	}
	call(introspect)
	call(introspect)
	require.Equal(t, http.StatusTooManyRequests, call(introspect))

	assert.Equal(t, http.StatusOK, call(revoke))
}

// Userinfo is counted by tenant and address, because its caller is no client.
func TestLimitJSONPerTenant_IsCountedPerTenantAndAddress(t *testing.T) {
	g, _ := gateWith(endpointPolicy())
	h := g.limitJSONPerTenant("userinfo", func(p port.RateLimitPolicy) port.RateRule { return p.UserInfo })(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	a, b := uuid.New(), uuid.New()
	call := func(tenant uuid.UUID, remote string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asClient(tenant, "", remote))
		return rec.Code
	}

	assert.Equal(t, http.StatusOK, call(a, "203.0.113.7:1"))
	assert.Equal(t, http.StatusOK, call(a, "203.0.113.7:2"))
	assert.Equal(t, http.StatusTooManyRequests, call(a, "203.0.113.7:3"))
	assert.Equal(t, http.StatusOK, call(b, "203.0.113.7:4"), "the same address asking another tenant has its own budget")
	assert.Equal(t, http.StatusOK, call(a, "203.0.113.8:1"), "and another address of the same tenant its own")
}
