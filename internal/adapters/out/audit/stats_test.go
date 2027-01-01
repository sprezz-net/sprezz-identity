package audit

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A healthy server says nothing.
func TestStats_NothingLostIsNothingSaid(t *testing.T) {
	sink := &collected{}
	reporter, _, clock := newStats(sink)
	clock.Advance(5 * time.Minute)

	assert.False(t, reporter.Report(context.Background()))

	assert.Zero(t, sink.count())
}

// What was lost is said once, in the trail of the administrative tenant, with the node that lost it.
func TestStats_WhatWasLostIsSaidInTheAdministrativeTrailWithTheNode(t *testing.T) {
	sink := &collected{}
	reporter, counters, clock := newStats(sink)
	counters.add(12, 3, 7)
	clock.Advance(5 * time.Minute)

	require.True(t, reporter.Report(context.Background()))

	e := sink.ofType(model.AuditPublisherStatsEvent)
	require.Len(t, e, 1)
	assert.Equal(t, adminTenantID, e[0].TenantID)
	assert.Equal(t, "admin.example.com", e[0].TenantDomain)
	assert.Equal(t, "12", e[0].Details["dropped"])
	assert.Equal(t, "3", e[0].Details["failed"])
	assert.Equal(t, "7", e[0].Details["folded"])
	assert.Equal(t, "300", e[0].Details["window_seconds"])
	assert.Equal(t, "pod-a", e[0].Details["node"])
	assert.Equal(t, model.AuditActorSystem, e[0].Actor.Kind)
	assert.Equal(t, model.AuditSeverityWarning, e[0].Severity, "lost events mean the trail is not complete")
	assert.Equal(t, model.AuditOutcomeFailure, e[0].Outcome)
}

// It says what changed since it last said, and not the total since the start.
func TestStats_EachReportSaysTheDifferenceAndNotTheTotal(t *testing.T) {
	sink := &collected{}
	reporter, counters, clock := newStats(sink)
	ctx := context.Background()
	counters.add(10, 0, 0)
	clock.Advance(time.Minute)
	require.True(t, reporter.Report(ctx))
	counters.add(4, 2, 0)
	clock.Advance(time.Minute)
	require.True(t, reporter.Report(ctx))
	clock.Advance(time.Minute)
	assert.False(t, reporter.Report(ctx), "nothing new is nothing said")

	e := sink.ofType(model.AuditPublisherStatsEvent)
	require.Len(t, e, 2)
	assert.Equal(t, "10", e[0].Details["dropped"])
	assert.Equal(t, "4", e[1].Details["dropped"])
	assert.Equal(t, "2", e[1].Details["failed"])
}

// When the sink refuses the report, what was lost is not forgotten: the next report carries it.
func TestStats_AReportThatWasRefusedIsCarriedByTheNextOne(t *testing.T) {
	sink := &flakySink{down: true}
	reporter, counters, clock := newStats(sink)
	ctx := context.Background()
	counters.add(5, 1, 0)
	clock.Advance(time.Minute)
	assert.False(t, reporter.Report(ctx), "the store is down")
	counters.add(2, 0, 0)
	sink.setDown(false)
	clock.Advance(time.Minute)

	require.True(t, reporter.Report(ctx))

	e := sink.ofType(model.AuditPublisherStatsEvent)
	require.Len(t, e, 1)
	assert.Equal(t, "7", e[0].Details["dropped"], "the 5 that could not be said, and the 2 since")
	assert.Equal(t, "1", e[0].Details["failed"])
	assert.Equal(t, "true", e[0].Details["includes_earlier_report"], "a reader of the log knows it repeats what it may have seen")
	assert.Equal(t, 2, sink.tried)
}

// Without the trail of the administrative tenant (not created yet, or the database is down) the numbers wait.
func TestStats_WithoutATrailToSayItInTheNumbersWait(t *testing.T) {
	sink := &collected{}
	counters := &fakeCounters{}
	clock := portmock.NewMockClock(time.Now())
	found := false
	reporter := NewStatsReporter(sink, clock, counters, counters, "", func(ctx context.Context) (uuid.UUID, string, bool) {
		if !found {
			return uuid.Nil, "", false
		}
		return adminFound(ctx)
	})
	counters.add(3, 0, 0)
	assert.False(t, reporter.Report(context.Background()))
	assert.Zero(t, sink.count())

	found = true
	require.True(t, reporter.Report(context.Background()))

	e := sink.ofType(model.AuditPublisherStatsEvent)[0]
	assert.Equal(t, "3", e.Details["dropped"])
	assert.NotContains(t, e.Details, "node", "no node name, no detail")
}
