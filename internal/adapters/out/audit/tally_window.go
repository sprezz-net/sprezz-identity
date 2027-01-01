package audit

import (
	"context"
	"strconv"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// Tick publishes the window if it is over. Every event that passes calls it, and so does Run, so a quiet server still reports
// its last window.
func (t *Tally) Tick(ctx context.Context) {
	for _, event := range t.closeWindow() {
		_ = t.next.Publish(ctx, event)
	}
}

// Flush publishes what is counted now, even if the window is not over. It is what a stop does.
func (t *Tally) Flush(ctx context.Context) {
	t.mu.Lock()
	events := t.drain(t.clock.Now())
	t.mu.Unlock()
	for _, event := range events {
		_ = t.next.Publish(ctx, event)
	}
}

// Run ticks until ctx is done, and then flushes. It makes a window that nobody is calling in still get published.
func (t *Tally) Run(ctx context.Context) {
	ticker := time.NewTicker(t.window / 4)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			t.Tick(ctx)
		case <-ctx.Done():
			t.Flush(context.Background())
			return
		}
	}
}

// closeWindow takes the events of the window that is over, if it is over.
func (t *Tally) closeWindow() []port.AuditEvent {
	now := t.clock.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.Sub(t.started) < t.window {
		return nil
	}
	return t.drain(now)
}

// drain makes the events of what is counted and empties it, and starts the next window on the boundary of the clock. The
// caller holds the lock.
func (t *Tally) drain(now time.Time) []port.AuditEvent {
	start, end := t.started, now.Truncate(t.window)
	if !end.After(start) {
		end = now
	}
	events := make([]port.AuditEvent, 0, len(t.counts))
	for key, c := range t.counts {
		events = append(events, t.rollupOf(key, c, start, end))
	}
	t.counts = make(map[tallyKey]*tallied)
	t.started = end
	return events
}

// rollupOf is the event of one client for one window. Its time is the end of the window it covers.
func (t *Tally) rollupOf(key tallyKey, c *tallied, start, end time.Time) port.AuditEvent {
	kind := model.IntrospectTokenRollupEvent
	if key.kind == model.UserInfoRequestCalledEvent {
		kind = model.UserInfoRequestRollupEvent
	}
	actor, clientID := port.AuditActor{Kind: model.AuditActorClient, ID: key.clientID}, key.clientID
	if key.clientID == "" || key.clientID == overflowClient {
		actor, clientID = port.AuditActor{Kind: model.AuditActorAnonymous}, ""
	}
	details := map[string]string{
		"count":          strconv.Itoa(c.active + c.inactive),
		"window_seconds": strconv.Itoa(int(end.Sub(start) / time.Second)),
		"window_start":   start.UTC().Format(time.RFC3339),
	}
	if kind == model.IntrospectTokenRollupEvent {
		details["active"] = strconv.Itoa(c.active)
		details["inactive"] = strconv.Itoa(c.inactive)
	}
	if key.clientID == overflowClient {
		details["clients"] = "other"
	}
	if t.node != "" {
		details["node"] = t.node
	}
	return port.AuditEvent{
		TenantID: key.tenant, TenantDomain: c.domain, Type: kind, OccurredAt: end,
		Outcome: model.AuditOutcomeSuccess, Severity: model.AuditSeverityInfo,
		Actor: actor, ClientID: clientID, Details: details,
	}
}
