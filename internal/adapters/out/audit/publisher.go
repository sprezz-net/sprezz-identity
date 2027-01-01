// Package audit publishes audit events: to the log of the process, for a collector, and to the audit store.
package audit

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// prepare is what every publisher does first: the time (from the clock of the server), the schema defaults and the
// cleaning of everything that must not be kept.
func prepare(clock port.Clock, event port.AuditEvent) port.AuditEvent {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = clock.Now()
	}
	if event.Outcome == "" {
		event.Outcome = model.AuditOutcomeSuccess
	}
	if event.Severity == "" {
		event.Severity = model.AuditSeverityInfo
	}
	if event.Actor.Kind == "" {
		event.Actor.Kind = model.AuditActorAnonymous
	}
	return event.Sanitized()
}

// ErrHandOffEvent is returned by a sink that is given an event the domain made for the Tally to count. Such an event is never
// stored or logged: a sink that gets one is wired without the Tally in front of it.
var ErrHandOffEvent = errors.New("audit: a hand-off event reached a sink, put the Tally in front of it")

func refuseHandOff(event port.AuditEvent) error {
	slog.Error("audit: a hand-off event reached a sink and was dropped", "event_type", string(event.Type))
	return ErrHandOffEvent
}

// SlogPublisher writes every event as one structured line to the logger, where a collector picks it up. It is the copy
// that survives the loss of the database, and it never blocks.
type SlogPublisher struct {
	logger *slog.Logger
	clock  port.Clock
}

var _ port.Event = (*SlogPublisher)(nil)

// NewSlogPublisher logs to the default logger when logger is nil.
func NewSlogPublisher(logger *slog.Logger, clock port.Clock) *SlogPublisher {
	if logger == nil {
		logger = slog.Default()
	}
	return &SlogPublisher{logger: logger, clock: clock}
}

func (p *SlogPublisher) Publish(ctx context.Context, event port.AuditEvent) error {
	if event.Type.HandOff() {
		return refuseHandOff(event)
	}
	e := prepare(p.clock, event)
	attrs := []slog.Attr{
		slog.String("audit", "1"),
		slog.Int("schema_version", model.AuditSchemaVersion),
		slog.String("event_id", e.EventID.String()),
		slog.String("event_type", string(e.Type)),
		slog.Time("occurred_at", e.OccurredAt),
		slog.String("tenant_id", e.TenantID.String()),
		slog.String("tenant_domain", e.TenantDomain),
		slog.String("outcome", string(e.Outcome)),
		slog.String("severity", string(e.Severity)),
		slog.String("actor_kind", string(e.Actor.Kind)),
		slog.String("actor_id", e.Actor.ID),
		slog.String("target_kind", e.Target.Kind),
		slog.String("target_id", e.Target.ID),
		slog.String("client_id", e.ClientID),
		slog.String("ip", e.Source.IP),
		slog.String("user_agent", e.Source.UserAgent),
		slog.String("request_id", e.Source.RequestID),
		slog.Int("aal", e.AAL),
		slog.Int("ial", e.IAL),
		slog.String("acr", e.ACR),
		slog.String("reason", e.Reason),
	}
	attrs = append(attrs, structuredAttrs(e)...)
	p.logger.LogAttrs(ctx, levelOf(e.Severity), "audit event", attrs...)
	return nil
}

func structuredAttrs(e port.AuditEvent) []slog.Attr {
	var attrs []slog.Attr
	if len(e.Details) > 0 {
		attrs = append(attrs, slog.Any("details", e.Details))
	}
	if len(e.Changes) > 0 {
		attrs = append(attrs, slog.Any("changes", e.Changes))
	}
	return attrs
}

func levelOf(s model.AuditSeverity) slog.Level {
	switch s {
	case model.AuditSeverityCritical:
		return slog.LevelError
	case model.AuditSeverityWarning:
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

// StorePublisher appends events to the audit store. An event of a noisy type goes through a bounded queue and is
// dropped, and counted, when the queue is full, so that whoever causes such events cannot slow the server down or fill
// the table; every other event is written before Publish returns, in the transaction of the context when the store is
// one (see port.Storage.InTransaction), and a failure is returned.
type StorePublisher struct {
	store   port.AuditStore
	clock   port.Clock
	queue   chan port.AuditEvent
	dropped atomic.Uint64
	failed  atomic.Uint64
}

var _ port.Event = (*StorePublisher)(nil)

// DefaultQueueSize is how many noisy events wait to be written.
const DefaultQueueSize = 1024

// NewStorePublisher starts a writer for the noisy events. It stops when ctx is done, after writing what is queued.
func NewStorePublisher(ctx context.Context, store port.AuditStore, clock port.Clock, queueSize int) *StorePublisher {
	if queueSize <= 0 {
		queueSize = DefaultQueueSize
	}
	p := &StorePublisher{store: store, clock: clock, queue: make(chan port.AuditEvent, queueSize)}
	go p.drain(ctx)
	return p
}

// Dropped is how many noisy events were dropped because the queue was full.
func (p *StorePublisher) Dropped() uint64 { return p.dropped.Load() }

// Failed is how many events the store refused.
func (p *StorePublisher) Failed() uint64 { return p.failed.Load() }

func (p *StorePublisher) Publish(ctx context.Context, event port.AuditEvent) error {
	if event.Type.HandOff() {
		return refuseHandOff(event)
	}
	if event.Persisted {
		return nil // the use case wrote it in its own transaction; it is given to the log only
	}
	e := prepare(p.clock, event)
	if e.Type.Noisy() {
		select {
		case p.queue <- e:
		default:
			p.dropped.Add(1)
		}
		return nil
	}
	if err := p.store.AppendAuditEvent(ctx, e); err != nil {
		p.failed.Add(1)
		return err
	}
	return nil
}

func (p *StorePublisher) drain(ctx context.Context) {
	for {
		select {
		case e := <-p.queue:
			p.write(ctx, e)
		case <-ctx.Done():
			p.flush()
			return
		}
	}
}

func (p *StorePublisher) flush() {
	for {
		select {
		case e := <-p.queue:
			p.write(context.Background(), e)
		default:
			return
		}
	}
}

func (p *StorePublisher) write(ctx context.Context, e port.AuditEvent) {
	if err := p.store.AppendAuditEvent(ctx, e); err != nil {
		p.failed.Add(1)
		slog.Error("audit event could not be stored", "event_type", string(e.Type), "event_id", e.EventID.String(), "error", err)
	}
}

// CompositePublisher publishes to every sink. The log goes first, so an event is on record even when the store fails.
// The error of the first sink that failed is returned, after every sink was tried.
type CompositePublisher struct {
	sinks []port.Event
}

var _ port.Event = (*CompositePublisher)(nil)

func NewCompositePublisher(sinks ...port.Event) *CompositePublisher {
	return &CompositePublisher{sinks: sinks}
}

func (c *CompositePublisher) Publish(ctx context.Context, event port.AuditEvent) error {
	var first error
	for _, sink := range c.sinks {
		if err := sink.Publish(ctx, event); err != nil && first == nil {
			first = err
		}
	}
	return first
}
