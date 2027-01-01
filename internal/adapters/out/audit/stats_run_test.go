package audit

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The reporter can be built without the rollup counter.
func TestStats_WithoutARollupCounterItStillReportsTheOthers(t *testing.T) {
	sink := &collected{}
	counters := &fakeCounters{}
	clock := portmock.NewMockClock(time.Now())
	reporter := NewStatsReporter(sink, clock, counters, nil, "", adminFound)
	counters.add(1, 0, 0)

	require.True(t, reporter.Report(context.Background()))

	assert.Equal(t, "0", sink.ofType(model.AuditPublisherStatsEvent)[0].Details["folded"])
}

// A stop says what was lost before it.
func TestStats_RunReportsOnTheTickAndOnceMoreWhenItStops(t *testing.T) {
	sink := &collected{}
	counters := &fakeCounters{}
	clock := portmock.NewMockClock(time.Now())
	reporter := NewStatsReporter(sink, clock, counters, counters, "", adminFound)
	ctx, stop := context.WithCancel(context.Background())
	counters.add(1, 0, 0)

	done := make(chan struct{})
	go func() { reporter.Run(ctx, 20*time.Millisecond); close(done) }()
	require.Eventually(t, func() bool { return sink.count() >= 1 }, 5*time.Second, 5*time.Millisecond, "the tick reported it")
	counters.add(0, 9, 0)
	stop()
	<-done

	events := sink.ofType(model.AuditPublisherStatsEvent)
	require.GreaterOrEqual(t, len(events), 2)
	assert.Equal(t, "9", events[len(events)-1].Details["failed"], "the last report is the one of the stop")
}

// It is an event of the trail, standard class: it is never queued or dropped by the mechanism it reports on.
func TestStats_TheEventIsStandardClassSoItIsNeverQueuedOrDropped(t *testing.T) {
	assert.Equal(t, model.AuditRetentionStandard, model.AuditPublisherStatsEvent.RetentionClass())
	assert.False(t, model.AuditPublisherStatsEvent.Noisy())
	assert.False(t, model.AuditPublisherStatsEvent.HandOff())
}

// The counters of the real publishers are what the reporter reads.
func TestStats_TheStorePublisherAndTheTallyAreWhatTheReporterReads(t *testing.T) {
	var _ Counters = (*StorePublisher)(nil)
	var _ Folded = (*Tally)(nil)
}

// The whole path with the real publisher: a store that cannot keep up makes the queue overflow, the publisher counts what it
// dropped, and the reporter says so in the trail. Without it the trail would look complete.
func TestStats_AQueueThatOverflowedIsSaidInTheTrail(t *testing.T) {
	store := &fakeStore{block: make(chan struct{})}
	clock := portmock.NewMockClock(time.Now())
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	publisher := NewStorePublisher(ctx, store, clock, 2)
	for range 30 {
		_ = publisher.Publish(ctx, refused("203.0.113.7", "client", "bad_secret"))
	}
	require.Greater(t, publisher.Dropped(), uint64(0))
	sink := &collected{}
	reporter := NewStatsReporter(sink, clock, publisher, nil, "pod-a", adminFound)

	require.True(t, reporter.Report(ctx))

	e := sink.ofType(model.AuditPublisherStatsEvent)
	require.Len(t, e, 1)
	assert.NotEqual(t, "0", e[0].Details["dropped"])
	assert.Equal(t, "0", e[0].Details["failed"])
	close(store.block)
}

// A store that refuses is counted as failed and said the same way.
func TestStats_AStoreThatRefusesIsSaidInTheTrail(t *testing.T) {
	store := &fakeStore{err: errors.New("connection reset")}
	clock := portmock.NewMockClock(time.Now())
	publisher := NewStorePublisher(context.Background(), store, clock, 0)
	locked := port.AuditEvent{TenantID: adminTenantID, Type: model.AccountLockedEvent}
	assert.Error(t, publisher.Publish(context.Background(), locked))
	sink := &collected{}

	require.True(t, NewStatsReporter(sink, clock, publisher, nil, "", adminFound).Report(context.Background()))

	assert.Equal(t, "1", sink.ofType(model.AuditPublisherStatsEvent)[0].Details["failed"])
}
