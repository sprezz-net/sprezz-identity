package audit

import (
	"context"
	"strconv"
	"sync"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// DefaultStatsInterval is how often the reporter looks at the counters.
const DefaultStatsInterval = 5 * time.Minute

// Counters are the numbers that the audit publishers keep of what the trail did not get. Each is a running total since the
// process started, so the reporter says what changed since it last looked.
type Counters interface {
	// Dropped is how many noisy events were thrown away because the queue to the store was full.
	Dropped() uint64
	// Failed is how many events the store refused.
	Failed() uint64
}

// Folded is the count of calls that the Tally counted under "(other)" because every slot was in use.
type Folded interface {
	Folded() uint64
}

// StatsReporter says, in the trail itself, when the trail did not get everything. A publisher that drops an event under load,
// or whose store refuses one, keeps a count that nothing reads, so the trail looked complete when it was not. Every interval the
// reporter publishes one AuditPublisherStatsEvent with what was lost since the last one, and publishes nothing when nothing was:
// a healthy server writes no stats.
//
// The numbers are per node, because each node loses its own events; the event names the node, and a reader adds them up.
//
// Where it goes. Losing events usually means the database is slow or down, and then an event written to it is lost too. So the
// event is published to the sink it is given (which writes to the log first) and, when that fails, what was not reported is kept
// and added to the next report, so nothing is forgotten. The copy in the log is the one that survives the database.
type StatsReporter struct {
	sink      port.Event
	clock     port.Clock
	tenantID  func(ctx context.Context) (uuid.UUID, string, bool)
	counters  Counters
	folded    Folded
	node      string
	mu        sync.Mutex
	reported  totals // what has been put in an event that was accepted
	lastAsked time.Time
	retrying  bool // the last report was refused by a sink after an earlier one may have reached the log
}

type totals struct {
	dropped, failed, folded uint64
}

// NewStatsReporter builds the reporter. tenant says which trail the event goes in: the administrative tenant, since these are
// numbers about the server and not about one tenant. folded may be nil.
func NewStatsReporter(sink port.Event, clock port.Clock, counters Counters, folded Folded, node string,
	tenant func(ctx context.Context) (uuid.UUID, string, bool)) *StatsReporter {
	return &StatsReporter{sink: sink, clock: clock, counters: counters, folded: folded, node: node, tenantID: tenant, lastAsked: clock.Now()}
}

func (r *StatsReporter) current() totals {
	t := totals{dropped: r.counters.Dropped(), failed: r.counters.Failed()}
	if r.folded != nil {
		t.folded = r.folded.Folded()
	}
	return t
}

// Report publishes what was lost since the last report that was accepted. It returns whether anything was published.
func (r *StatsReporter) Report(ctx context.Context) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	current := r.current()
	delta := totals{
		dropped: current.dropped - r.reported.dropped,
		failed:  current.failed - r.reported.failed,
		folded:  current.folded - r.reported.folded,
	}
	since := r.lastAsked
	r.lastAsked = now
	if delta == (totals{}) {
		return false
	}
	tenant, domain, ok := r.tenantID(ctx)
	if !ok {
		return false // no trail to say it in yet: the numbers are kept and said at the next report
	}
	event := port.AuditEvent{
		TenantID:     tenant,
		TenantDomain: domain,
		Type:         model.AuditPublisherStatsEvent,
		OccurredAt:   now,
		Outcome:      model.AuditOutcomeFailure,
		Severity:     model.AuditSeverityWarning,
		Actor:        port.AuditActor{Kind: model.AuditActorSystem, ID: "audit-publisher"},
		Details: map[string]string{
			"dropped":        strconv.FormatUint(delta.dropped, 10),
			"failed":         strconv.FormatUint(delta.failed, 10),
			"folded":         strconv.FormatUint(delta.folded, 10),
			"window_seconds": strconv.Itoa(int(now.Sub(since) / time.Second)),
		},
	}
	if r.node != "" {
		event.Details["node"] = r.node
	}
	if r.retrying {
		// The log goes first, so the report that was refused by the store is in the log, and this one holds its numbers again and
		// more. A reader of the log takes the latest of a run of retries and not the sum.
		event.Details["includes_earlier_report"] = "true"
	}
	if err := r.sink.Publish(ctx, event); err != nil {
		r.retrying = true
		return false // not accepted: it is not marked as reported, so the next report carries it
	}
	r.retrying = false
	r.reported = current
	return true
}

// Run reports on every tick until ctx is done, and once more at the end, so that a stop says what was lost before it.
func (r *StatsReporter) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultStatsInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.Report(ctx)
		case <-ctx.Done():
			r.Report(context.Background())
			return
		}
	}
}
