package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The refusal is published with the limit and the client that went over it, and with neither the key nor anything of the request.
func TestLimitClient_ARefusalNamesTheLimitAndTheClientButNotTheKey(t *testing.T) {
	f := newClientLimitFixture(t, "introspect", introspectRule)
	tenant := uuid.New()
	for range 3 {
		f.call(asClient(tenant, "rs-1", "203.0.113.7:1"))
	}

	events := f.sink.ofType(model.RateLimitExceededEvent)

	require.Len(t, events, 1)
	assert.Equal(t, "introspect", events[0].Details["limit"])
	assert.Equal(t, "rs-1", events[0].ClientID)
	assert.Equal(t, port.AuditActor{Kind: model.AuditActorClient, ID: "rs-1"}, events[0].Actor)
	assert.Equal(t, model.AuditOutcomeDenied, events[0].Outcome)
	for _, v := range events[0].Details {
		assert.NotContains(t, v, tenant.String(), "the key is not recorded")
	}
}

// A request that reaches the limit without a client is not free: it is counted by its address.
func TestLimitClient_ACallWithoutAClientIsCountedByItsAddress(t *testing.T) {
	f := newClientLimitFixture(t, "introspect", introspectRule)
	tenant := uuid.New()
	f.call(asClient(tenant, "", "203.0.113.7:1"))
	f.call(asClient(tenant, "", "203.0.113.7:2"))

	assert.Equal(t, http.StatusTooManyRequests, f.call(asClient(tenant, "", "203.0.113.7:3")).Code)
	assert.Equal(t, http.StatusOK, f.call(asClient(tenant, "", "203.0.113.8:1")).Code)
	assert.Empty(t, f.sink.ofType(model.RateLimitExceededEvent)[0].ClientID)
}

func TestLimitClient_IsOffWhenLimitingIsOff(t *testing.T) {
	policy := endpointPolicy()
	policy.Enabled = false
	g, _ := gateWith(policy)
	reached := 0
	h := g.limitClient("introspect", introspectRule)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))

	for range 10 {
		h.ServeHTTP(httptest.NewRecorder(), asClient(uuid.New(), "rs-1", "203.0.113.7:1"))
	}

	assert.Equal(t, 10, reached)
}

type brokenLimiter struct{}

func (brokenLimiter) Allow(context.Context, string, port.RateRule) (port.RateDecision, error) {
	return port.RateDecision{}, errors.New("the limiter is down")
}

func (brokenLimiter) Check(context.Context, string, port.RateRule) (port.RateDecision, error) {
	return port.RateDecision{}, errors.New("the limiter is down")
}

// A limiter that fails is not allowed to lock every resource server out.
func TestLimitClient_ALimiterThatFailsLetsTheCallThrough(t *testing.T) {
	g := newRateGate()
	g.configure(brokenLimiter{}, endpointPolicy())
	reached := 0
	h := g.limitClient("introspect", introspectRule)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))

	for range 5 {
		h.ServeHTTP(httptest.NewRecorder(), asClient(uuid.New(), "rs-1", "203.0.113.7:1"))
	}

	assert.Equal(t, 5, reached)
}
