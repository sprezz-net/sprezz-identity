package audit

import (
	"context"
	"strconv"
	"sync"
	"time"

	"sprezz-identity/internal/domain/port"
)

const (
	// DefaultThrottleWindow is how long a repeat of an event that an attacker can make at will is held back.
	DefaultThrottleWindow = time.Minute
	// DefaultThrottleKeys is how many different events are tracked at once.
	DefaultThrottleKeys = 10_000
)

// Throttle lets one event of a kind through per window, for every event that an attacker can repeat at will (the noisy
// types of model.AuditEventType.Noisy), and counts the rest. The count is added to the next event that passes, as
// details.suppressed, so the trail still says how much there was. Every other event passes untouched, always: a lockout, a
// key rotation or a token reuse is never held back.
//
// An event is the same as another when its type, tenant, address, actor and reason are, so one address refused for fifty
// accounts makes fifty events, and one address refused for one account makes one a minute.
//
// It keeps its state in memory, per node, like the rate limiter; it is bounded, and a key that does not fit is let through
// untracked: to report too much is better than to hide something that was not seen before.
type Throttle struct {
	next    port.Event
	clock   port.Clock
	window  time.Duration
	maxKeys int

	mu      sync.Mutex
	seen    map[throttleKey]*throttled
	swept   time.Time
	dropped uint64
}

type throttleKey struct {
	kind, tenant, ip, actor, reason string
}

type throttled struct {
	until      time.Time
	suppressed int
}

var _ port.Event = (*Throttle)(nil)

// NewThrottle wraps a sink. A window or a key limit that is not positive takes the default.
func NewThrottle(next port.Event, clock port.Clock, window time.Duration, maxKeys int) *Throttle {
	if window <= 0 {
		window = DefaultThrottleWindow
	}
	if maxKeys <= 0 {
		maxKeys = DefaultThrottleKeys
	}
	return &Throttle{next: next, clock: clock, window: window, maxKeys: maxKeys, seen: make(map[throttleKey]*throttled)}
}

// Suppressed is how many events were held back and not yet reported by a later one, summed over every key: what is not
// yet in the trail.
func (t *Throttle) Suppressed() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	var n uint64
	for _, s := range t.seen {
		n += uint64(s.suppressed)
	}
	return n
}

func (t *Throttle) Publish(ctx context.Context, event port.AuditEvent) error {
	if !event.Type.Noisy() {
		return t.next.Publish(ctx, event)
	}
	suppressed, pass := t.admit(ctx, event)
	if !pass {
		return nil
	}
	if suppressed > 0 {
		details := make(map[string]string, len(event.Details)+1)
		for k, v := range event.Details {
			details[k] = v
		}
		details["suppressed"] = strconv.Itoa(suppressed)
		event.Details = details
	}
	return t.next.Publish(ctx, event)
}

// admit says whether the event passes, and how many events of its key were held back since the last one that did.
func (t *Throttle) admit(ctx context.Context, event port.AuditEvent) (suppressed int, pass bool) {
	source := event.Source
	if source.IP == "" {
		source = port.RequestSourceFrom(ctx)
	}
	key := throttleKey{
		kind: string(event.Type), tenant: event.TenantID.String(), ip: source.IP, actor: event.Actor.ID, reason: event.Reason,
	}
	now := t.clock.Now()

	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweep(now)
	state, known := t.seen[key]
	switch {
	case !known:
		if len(t.seen) >= t.maxKeys {
			t.dropped++
			return 0, true // no room to track it: report it
		}
		t.seen[key] = &throttled{until: now.Add(t.window)}
		return 0, true
	case now.Before(state.until):
		state.suppressed++
		return 0, false
	default:
		suppressed = state.suppressed
		state.suppressed, state.until = 0, now.Add(t.window)
		return suppressed, true
	}
}

// sweep forgets the keys whose window is over and that have nothing to report, at most once per window.
func (t *Throttle) sweep(now time.Time) {
	if now.Sub(t.swept) < t.window {
		return
	}
	t.swept = now
	for key, state := range t.seen {
		if !now.Before(state.until) && state.suppressed == 0 {
			delete(t.seen, key)
		}
	}
}

// Untracked is how many events were let through without being tracked, because every slot was in use.
func (t *Throttle) Untracked() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped
}
