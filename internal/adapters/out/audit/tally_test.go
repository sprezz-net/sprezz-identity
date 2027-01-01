package audit

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var tallyTenant = uuid.New()

func introspected(tenant uuid.UUID, client, answer string) port.AuditEvent {
	return port.AuditEvent{TenantID: tenant, TenantDomain: "acme.example.com", Type: model.IntrospectTokenCalledEvent, ClientID: client, Details: map[string]string{"answer": answer}}
}

func userinfoed(tenant uuid.UUID, client string) port.AuditEvent {
	return port.AuditEvent{TenantID: tenant, TenantDomain: "acme.example.com", Type: model.UserInfoRequestCalledEvent, ClientID: client}
}

func newTally(maxKeys int) (*Tally, *collected, *portmock.MockClock) {
	sink := &collected{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 20, 0, time.UTC)) // 20 s into a minute
	return NewTally(sink, clock, time.Minute, maxKeys, "pod-a"), sink, clock
}

func (c *collected) ofType(kind model.AuditEventType) []port.AuditEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []port.AuditEvent
	for _, e := range c.events {
		if e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

// A minute of answered calls is one event per client, with the count and the split of the answers.
func TestTally_AMinuteOfIntrospectionsIsOneEventPerClientWithTheCountAndTheAnswers(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()
	for range 7 {
		require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "api", "active")))
	}
	for range 3 {
		require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "api", "inactive")))
	}
	require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "batch", "active")))
	assert.Zero(t, sink.count(), "nothing is published while the window is open")

	clock.Advance(time.Minute)
	tally.Tick(ctx)

	rollups := sink.ofType(model.IntrospectTokenRollupEvent)
	require.Len(t, rollups, 2)
	byClient := map[string]port.AuditEvent{}
	for _, e := range rollups {
		byClient[e.ClientID] = e
	}
	api := byClient["api"]
	assert.Equal(t, "10", api.Details["count"])
	assert.Equal(t, "7", api.Details["active"])
	assert.Equal(t, "3", api.Details["inactive"])
	assert.Equal(t, "60", api.Details["window_seconds"])
	assert.Equal(t, model.AuditActorClient, api.Actor.Kind)
	assert.Equal(t, "api", api.Actor.ID)
	assert.Equal(t, tallyTenant, api.TenantID)
	assert.Equal(t, "pod-a", api.Details["node"])
	assert.Equal(t, "1", byClient["batch"].Details["count"])
}

func TestTally_TheWindowStartsAndEndsOnTheBoundaryOfTheClock(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()
	require.NoError(t, tally.Publish(ctx, userinfoed(tallyTenant, "app")))

	clock.Advance(50 * time.Second) // 10:01:10
	tally.Tick(ctx)

	e := sink.ofType(model.UserInfoRequestRollupEvent)
	require.Len(t, e, 1)
	assert.Equal(t, time.Date(2026, 5, 1, 10, 1, 0, 0, time.UTC), e[0].OccurredAt, "the event is dated at the end of the window it covers")
	assert.Equal(t, "2026-05-01T10:00:00Z", e[0].Details["window_start"])
	assert.Equal(t, "60", e[0].Details["window_seconds"])
}

// A userinfo rollup has no answers to split, and is a different event from an introspection.
func TestTally_UserInfoAndIntrospectionAreCountedApartAndUserInfoHasNoAnswerSplit(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()
	require.NoError(t, tally.Publish(ctx, userinfoed(tallyTenant, "app")))
	require.NoError(t, tally.Publish(ctx, userinfoed(tallyTenant, "app")))
	require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "app", "active")))

	clock.Advance(time.Minute)
	tally.Tick(ctx)

	user := sink.ofType(model.UserInfoRequestRollupEvent)
	require.Len(t, user, 1)
	assert.Equal(t, "2", user[0].Details["count"])
	assert.NotContains(t, user[0].Details, "active")
	assert.Len(t, sink.ofType(model.IntrospectTokenRollupEvent), 1)
}
