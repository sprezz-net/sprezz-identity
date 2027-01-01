package audit

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A flood of different client names cannot grow the memory, and the total of the tenant is still right.
func TestTally_ClientsThatDoNotFitAreCountedTogetherAndTheTotalIsRight(t *testing.T) {
	tally, sink, clock := newTally(3)
	ctx := context.Background()
	for i := range 20 {
		require.NoError(t, tally.Publish(ctx, introspected(tallyTenant, "client-"+strconv.Itoa(i), "active")))
	}
	assert.Equal(t, uint64(17), tally.Folded())

	clock.Advance(time.Minute)
	tally.Tick(ctx)

	total := 0
	var overflow port.AuditEvent
	for _, e := range sink.ofType(model.IntrospectTokenRollupEvent) {
		n, err := strconv.Atoi(e.Details["count"])
		require.NoError(t, err)
		total += n
		if e.Details["clients"] == "other" {
			overflow = e
		}
	}
	assert.Equal(t, 20, total)
	assert.Equal(t, model.AuditActorAnonymous, overflow.Actor.Kind, "the overflow is not a client")
	assert.Empty(t, overflow.ClientID)
}

// Two nodes that count their own share for the same minute give rows that add up to the calls that were made.
func TestTally_TwoNodesWriteRowsForTheSameWindowThatAddUp(t *testing.T) {
	sink := &collected{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 20, 0, time.UTC))
	podA := NewTally(sink, clock, time.Minute, 0, "pod-a")
	podB := NewTally(sink, clock, time.Minute, 0, "pod-b")
	ctx := context.Background()
	for range 60 {
		require.NoError(t, podA.Publish(ctx, introspected(tallyTenant, "api", "active")))
	}
	for range 40 {
		require.NoError(t, podB.Publish(ctx, introspected(tallyTenant, "api", "active")))
	}

	clock.Advance(time.Minute)
	podA.Tick(ctx)
	podB.Tick(ctx)

	rows := sink.ofType(model.IntrospectTokenRollupEvent)
	require.Len(t, rows, 2)
	total, nodes, windows := 0, map[string]bool{}, map[string]bool{}
	for _, e := range rows {
		n, _ := strconv.Atoi(e.Details["count"])
		total += n
		nodes[e.Details["node"]] = true
		windows[e.Details["window_start"]] = true
	}
	assert.Equal(t, 100, total)
	assert.Equal(t, map[string]bool{"pod-a": true, "pod-b": true}, nodes)
	assert.Len(t, windows, 1, "both rows cover the same minute, so they can be summed")
}

func TestTally_WithoutANodeNameTheEventLeavesItOut(t *testing.T) {
	sink := &collected{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 20, 0, time.UTC))
	tally := NewTally(sink, clock, time.Minute, 0, "")
	ctx := context.Background()
	require.NoError(t, tally.Publish(ctx, userinfoed(tallyTenant, "app")))
	clock.Advance(time.Minute)

	tally.Tick(ctx)

	assert.NotContains(t, sink.ofType(model.UserInfoRequestRollupEvent)[0].Details, "node")
}

// Calls from many goroutines are all counted. The clock is fixed, so the race detector looks at the Tally only.
func TestTally_ManyGoroutinesCountEveryCall(t *testing.T) {
	sink := &collected{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 20, 0, time.UTC))
	tally := NewTally(sink, clock, time.Minute, 0, "")
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = tally.Publish(context.Background(), introspected(tallyTenant, "api", "active"))
			}
		}()
	}
	wg.Wait()

	tally.Flush(context.Background())

	got := sink.ofType(model.IntrospectTokenRollupEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "1600", got[0].Details["count"])
}

// A hand-off event that reaches a sink is a wiring mistake, and the sink says so instead of storing it.
func TestSinks_RefuseAHandOffEvent(t *testing.T) {
	clock := portmock.NewMockClock(time.Now())
	ctx := context.Background()

	assert.ErrorIs(t, NewSlogPublisher(nil, clock).Publish(ctx, introspected(tallyTenant, "api", "active")), ErrHandOffEvent)
	store := &fakeStore{}
	assert.ErrorIs(t, NewStorePublisher(ctx, store, clock, 1).Publish(ctx, userinfoed(tallyTenant, "app")), ErrHandOffEvent)
	assert.Zero(t, store.count())
}
