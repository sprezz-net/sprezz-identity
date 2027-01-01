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

// The calls of one tenant are never counted with the calls of another, even for a client of the same name.
func TestTally_TheCallsOfOneTenantAreNeverCountedWithAnother(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()
	other := uuid.New()
	for range 4 {
		require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "api", "active")))
	}
	require.NoError(t, tally.Publish(ctx, introspected(other, "api", "active")))

	clock.Advance(time.Minute)
	tally.Tick(ctx)

	counts := map[uuid.UUID]string{}
	for _, e := range sink.ofType(model.IntrospectTokenRollupEvent) {
		counts[e.TenantID] = e.Details["count"]
	}
	assert.Equal(t, map[uuid.UUID]string{tallyTenant: "4", other: "1"}, counts)
}

// Nothing the counted call was about is in the rollup.
func TestTally_TheRollupHoldsNoTokenNoSubjectAndNoAddress(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()
	e := introspected(tallyTenant, "api", "active")
	e.Source = port.RequestSource{IP: "203.0.113.9", UserAgent: "curl/8"}
	e.Target = port.AuditTarget{Kind: "user", ID: "the-subject"}
	e.Details["token"] = "eyJ.secret.token"
	require.NoError(t, tally.Publish(ctx, e))

	clock.Advance(time.Minute)
	tally.Tick(ctx)

	got := sink.ofType(model.IntrospectTokenRollupEvent)
	require.Len(t, got, 1)
	assert.Empty(t, got[0].Source.IP)
	assert.Empty(t, got[0].Target.ID)
	assert.NotContains(t, got[0].Details, "token")
	for _, v := range got[0].Details {
		assert.NotContains(t, v, "secret")
		assert.NotContains(t, v, "203.0.113.9")
	}
}

// The hand-off events are counted and never passed on, and every other event passes at once.
func TestTally_TheHandOffEventsAreNeverPassedOnAndEveryOtherEventIs(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()

	require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "api", "active")))
	require.NoError(t, tally.Publish(ctx, port.AuditEvent{TenantID: tallyTenant, Type: model.AccountLockedEvent}))
	clock.Advance(time.Minute)
	tally.Tick(ctx)

	assert.Empty(t, sink.ofType(model.IntrospectTokenCalledEvent))
	assert.Len(t, sink.ofType(model.AccountLockedEvent), 1)
}

// A window with no calls publishes nothing, and a quiet server does not make events out of nothing.
func TestTally_AWindowWithoutCallsPublishesNothing(t *testing.T) {
	tally, sink, clock := newTally(0)
	clock.Advance(5 * time.Minute)

	tally.Tick(context.Background())

	assert.Zero(t, sink.count())
}

// A stop publishes the open window, so that a deploy loses nothing, and only once.
func TestTally_AFlushPublishesTheOpenWindowOnce(t *testing.T) {
	tally, sink, clock := newTally(0)
	ctx := context.Background()
	require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "api", "active")))
	clock.Advance(10 * time.Second)

	tally.Flush(ctx)
	tally.Flush(ctx)

	got := sink.ofType(model.IntrospectTokenRollupEvent)
	require.Len(t, got, 1, "a second flush has nothing left to say")
	assert.Equal(t, "1", got[0].Details["count"])
}

func TestTally_RunFlushesWhatIsCountedWhenTheContextIsDone(t *testing.T) {
	sink := &collected{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 20, 0, time.UTC))
	tally := NewTally(sink, clock, 40*time.Millisecond, 0, "")
	ctx, stop := context.WithCancel(context.Background())
	require.NoError(t, tally.Publish(ctx, userinfoed(tallyTenant, "app")))

	done := make(chan struct{})
	go func() { tally.Run(ctx); close(done) }()
	stop()
	<-done

	assert.Len(t, sink.ofType(model.UserInfoRequestRollupEvent), 1)
}
