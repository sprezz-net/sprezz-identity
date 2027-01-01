package audit

import (
	"context"
	"errors"
	"sync"
	"time"

	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
)

// fakeCounters are running totals that a test moves by hand.
type fakeCounters struct {
	mu                      sync.Mutex
	dropped, failed, folded uint64
}

func (f *fakeCounters) Dropped() uint64 { f.mu.Lock(); defer f.mu.Unlock(); return f.dropped }
func (f *fakeCounters) Failed() uint64  { f.mu.Lock(); defer f.mu.Unlock(); return f.failed }
func (f *fakeCounters) Folded() uint64  { f.mu.Lock(); defer f.mu.Unlock(); return f.folded }

func (f *fakeCounters) add(dropped, failed, folded uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropped, f.failed, f.folded = f.dropped+dropped, f.failed+failed, f.folded+folded
}

// flakySink refuses events while it is told to, like a store that is down, and keeps what it accepted.
type flakySink struct {
	collected
	mu2   sync.Mutex
	down  bool
	tried int
}

func (f *flakySink) Publish(ctx context.Context, e port.AuditEvent) error {
	f.mu2.Lock()
	f.tried++
	down := f.down
	f.mu2.Unlock()
	if down {
		return errors.New("store is down")
	}
	return f.collected.Publish(ctx, e)
}

func (f *flakySink) setDown(v bool) { f.mu2.Lock(); f.down = v; f.mu2.Unlock() }

var adminTenantID = uuid.New()

func adminFound(context.Context) (uuid.UUID, string, bool) {
	return adminTenantID, "admin.example.com", true
}

func newStats(sink port.Event) (*StatsReporter, *fakeCounters, *portmock.MockClock) {
	counters := &fakeCounters{}
	clock := portmock.NewMockClock(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	return NewStatsReporter(sink, clock, counters, counters, "pod-a", adminFound), counters, clock
}
