package audit

import (
	"context"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type collected struct {
	mu     sync.Mutex
	events []port.AuditEvent
}

func (c *collected) Publish(_ context.Context, e port.AuditEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}

func (c *collected) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

var throttleTenant = uuid.New()

func refused(ip, actor, reason string) port.AuditEvent {
	return port.AuditEvent{
		TenantID: throttleTenant, Type: model.ClientAuthenticationFailedEvent, Actor: port.AuditActor{ID: actor}, Reason: reason,
		Source: port.RequestSource{IP: ip}, Details: map[string]string{"endpoint": "/oauth/token"},
	}
}

func newThrottle(maxKeys int) (*Throttle, *collected, *portmock.MockClock) {
	sink := &collected{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	return NewThrottle(sink, clock, time.Minute, maxKeys), sink, clock
}

func TestThrottle_TheFirstEventPassesAndTheRepeatsInTheWindowAreHeldBack(t *testing.T) {
	th, sink, _ := newThrottle(100)

	for i := 0; i < 50; i++ {
		require.NoError(t, th.Publish(context.Background(), refused("203.0.113.7", "client-a", "bad_secret")))
	}

	assert.Equal(t, 1, sink.count(), "fifty refusals of one client from one address in a minute are one event")
	assert.Equal(t, uint64(49), th.Suppressed())
}

func TestThrottle_TheNextEventCarriesTheCountOfWhatWasHeldBack(t *testing.T) {
	th, sink, clock := newThrottle(100)
	for i := 0; i < 5; i++ {
		require.NoError(t, th.Publish(context.Background(), refused("203.0.113.7", "client-a", "bad_secret")))
	}
	assert.NotContains(t, sink.events[0].Details, "suppressed", "the first has nothing held back")

	clock.Advance(time.Minute)
	require.NoError(t, th.Publish(context.Background(), refused("203.0.113.7", "client-a", "bad_secret")))

	require.Equal(t, 2, sink.count())
	assert.Equal(t, "4", sink.events[1].Details["suppressed"])
	assert.Equal(t, "/oauth/token", sink.events[1].Details["endpoint"], "what the event said is kept")
	assert.Zero(t, th.Suppressed(), "reported, so nothing is owed")

	clock.Advance(time.Minute)
	require.NoError(t, th.Publish(context.Background(), refused("203.0.113.7", "client-a", "bad_secret")))
	assert.NotContains(t, sink.events[2].Details, "suppressed", "and it is not carried twice")
}

func TestThrottle_WhatTheCallerSentIsNotChanged(t *testing.T) {
	th, _, clock := newThrottle(100)
	ev := refused("203.0.113.7", "client-a", "bad_secret")
	require.NoError(t, th.Publish(context.Background(), ev))
	require.NoError(t, th.Publish(context.Background(), ev))
	clock.Advance(time.Minute)

	require.NoError(t, th.Publish(context.Background(), ev))

	assert.NotContains(t, ev.Details, "suppressed", "the map of the caller is copied, not written to")
}

// One address that is refused for fifty accounts is fifty facts, and an investigator needs all of them.
func TestThrottle_EventsThatDifferInAnyPartOfTheKeyAreIndependent(t *testing.T) {
	th, sink, _ := newThrottle(100)
	base := refused("203.0.113.7", "client-a", "bad_secret")
	other := func(mutate func(*port.AuditEvent)) port.AuditEvent { e := base; mutate(&e); return e }

	for _, e := range []port.AuditEvent{
		base,
		other(func(e *port.AuditEvent) { e.Source.IP = "203.0.113.8" }),
		other(func(e *port.AuditEvent) { e.Actor.ID = "client-b" }),
		other(func(e *port.AuditEvent) { e.Reason = "unknown_client" }),
		other(func(e *port.AuditEvent) { e.TenantID = uuid.New() }),
		other(func(e *port.AuditEvent) { e.Type = model.DPoPProofRejectedEvent }),
	} {
		require.NoError(t, th.Publish(context.Background(), e))
	}

	assert.Equal(t, 6, sink.count())
	assert.Zero(t, th.Suppressed())
}

// A lockout, a key rotation or a token reuse must never be held back, however often it happens.
func TestThrottle_EventsThatAreNotNoisyAlwaysPass(t *testing.T) {
	th, sink, _ := newThrottle(100)
	for _, kind := range []model.AuditEventType{model.AccountLockedEvent, model.RefreshTokenReuseDetectedEvent, model.SigningKeyActivatedEvent} {
		for i := 0; i < 5; i++ {
			e := refused("203.0.113.7", "client-a", "x")
			e.Type = kind
			require.NoError(t, th.Publish(context.Background(), e))
		}
	}

	assert.Equal(t, 15, sink.count())
	assert.Zero(t, th.Suppressed())
}

func TestThrottle_TheAddressComesFromTheContextWhenTheEventHasNone(t *testing.T) {
	th, sink, _ := newThrottle(100)
	a := port.WithRequestSource(context.Background(), port.RequestSource{IP: "203.0.113.7"})
	b := port.WithRequestSource(context.Background(), port.RequestSource{IP: "203.0.113.8"})
	e := refused("", "client-a", "bad_secret")

	require.NoError(t, th.Publish(a, e))
	require.NoError(t, th.Publish(a, e))
	require.NoError(t, th.Publish(b, e))

	assert.Equal(t, 2, sink.count(), "two addresses, one event each")
}
