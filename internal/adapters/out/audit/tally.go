package audit

import (
	"context"
	"sync"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

const (
	// DefaultTallyWindow is how long the answered calls of a client are counted before they are published as one event.
	DefaultTallyWindow = time.Minute
	// DefaultTallyKeys is how many different clients are counted at once.
	DefaultTallyKeys = 10_000
)

// overflowClient names the key that holds the clients that did not fit.
const overflowClient = "(other)"

// answerInactive is what the domain says in details.answer of an introspection that was answered with active false.
const answerInactive = "inactive"

// Tally turns the answered calls of introspection and userinfo into one event per client and window. The domain says that a
// call was answered with an event that is never stored (model.AuditEventType.HandOff); the Tally takes those, counts them, and
// publishes a Rollup event when the window is over. Every other event passes to the next sink untouched.
//
// A resource server introspects a token on every request it gets and a client calls userinfo on every read of a profile, so an
// event for each call would be an access log that dwarfs the rest of the trail. The rollup keeps what the trail is for, that it
// happened, how much, and who did it, without a row for each call. What it does not keep: a token, a subject or an address.
// An address would make a key of every client machine and turn the rollup back into an access log.
//
// It works per node, in memory, like the throttle. With several pods each writes its own rollup for a window, so a reader sums
// the rows of a window to get the total. The windows are aligned to the clock (the start of the minute), so the rows of the
// pods cover the same minute and add up. A stop flushes what is counted; a crash loses at most the open window of that node.
//
// The number of clients is bounded. A client that finds no free slot is counted in one overflow key of its tenant, so a flood of
// different client names cannot grow the memory, and the total of the tenant is still right.
type Tally struct {
	next    port.Event
	clock   port.Clock
	window  time.Duration
	maxKeys int
	node    string

	mu      sync.Mutex
	counts  map[tallyKey]*tallied
	started time.Time // the start of the window being counted
	folded  uint64
}

type tallyKey struct {
	kind     model.AuditEventType // the Called event that is counted
	tenant   uuid.UUID
	clientID string
}

// tallied is what one client did in the open window. For an introspection, active and inactive are the two answers; for
// userinfo every call is in active.
type tallied struct {
	domain   string
	active   int
	inactive int
}

var _ port.Event = (*Tally)(nil)

// NewTally wraps a sink. A window or a key limit that is not positive takes the default. node says which node wrote the rollup
// (the name of the pod), and is left out of the event when empty.
func NewTally(next port.Event, clock port.Clock, window time.Duration, maxKeys int, node string) *Tally {
	if window <= 0 {
		window = DefaultTallyWindow
	}
	if maxKeys <= 0 {
		maxKeys = DefaultTallyKeys
	}
	return &Tally{
		next: next, clock: clock, window: window, maxKeys: maxKeys, node: node,
		counts: make(map[tallyKey]*tallied), started: clock.Now().Truncate(window),
	}
}

// Folded is how many calls were counted in an overflow key because every slot was in use.
func (t *Tally) Folded() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.folded
}

func (t *Tally) Publish(ctx context.Context, event port.AuditEvent) error {
	t.Tick(ctx)
	if !event.Type.HandOff() {
		return t.next.Publish(ctx, event)
	}
	t.count(event)
	return nil
}

// count adds a call to its client.
func (t *Tally) count(event port.AuditEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := tallyKey{kind: event.Type, tenant: event.TenantID, clientID: event.ClientID}
	entry := t.counts[key]
	if entry == nil && len(t.counts) >= t.maxKeys {
		key.clientID = overflowClient
		t.folded++
		entry = t.counts[key]
	}
	if entry == nil {
		entry = &tallied{domain: event.TenantDomain}
		t.counts[key] = entry
	}
	if event.Details["answer"] == answerInactive {
		entry.inactive++
	} else {
		entry.active++
	}
}
