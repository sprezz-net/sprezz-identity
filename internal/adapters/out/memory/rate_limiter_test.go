package memory

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Token bucket: how many, how fast, and for whom
// =============================================================================

var fiveInAMinute = port.RateRule{Requests: 5, Window: time.Minute}

func newLimiter(capacity int) (*RateLimiter, *portmock.MockClock) {
	clock := portmock.NewMockClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	return NewRateLimiter(clock, capacity), clock
}

func allow(t *testing.T, l *RateLimiter, key string, rule port.RateRule) port.RateDecision {
	t.Helper()
	d, err := l.Allow(context.Background(), key, rule)
	require.NoError(t, err)
	return d
}

func TestRateLimiter_AllowsTheBurstThenRefuses(t *testing.T) {
	l, _ := newLimiter(0)

	for i := range 5 {
		assert.True(t, allow(t, l, "k", fiveInAMinute).Allowed, "event %d is within the rule", i+1)
	}
	refused := allow(t, l, "k", fiveInAMinute)

	assert.False(t, refused.Allowed)
	assert.Equal(t, 12*time.Second, refused.RetryAfter, "five a minute is one every twelve seconds")
}

func TestRateLimiter_RefillsAtTheRateOfTheRule(t *testing.T) {
	l, clock := newLimiter(0)
	for range 5 {
		allow(t, l, "k", fiveInAMinute)
	}

	clock.Advance(11 * time.Second)
	assert.False(t, allow(t, l, "k", fiveInAMinute).Allowed, "not yet: one comes back after twelve seconds")
	clock.Advance(1 * time.Second)
	assert.True(t, allow(t, l, "k", fiveInAMinute).Allowed, "one has come back")
	assert.False(t, allow(t, l, "k", fiveInAMinute).Allowed, "and only one")
}

func TestRateLimiter_NeverHoldsMoreThanTheBurst(t *testing.T) {
	l, clock := newLimiter(0)
	allow(t, l, "k", fiveInAMinute)

	clock.Advance(24 * time.Hour)

	for range 5 {
		assert.True(t, allow(t, l, "k", fiveInAMinute).Allowed)
	}
	assert.False(t, allow(t, l, "k", fiveInAMinute).Allowed, "a long quiet time does not bank more than the burst")
}

func TestRateLimiter_ABurstLargerThanTheRateIsHonoured(t *testing.T) {
	l, _ := newLimiter(0)
	rule := port.RateRule{Requests: 1, Window: time.Minute, Burst: 3}

	for range 3 {
		assert.True(t, allow(t, l, "k", rule).Allowed)
	}

	assert.False(t, allow(t, l, "k", rule).Allowed)
}

func TestRateLimiter_KeysAreCountedApart(t *testing.T) {
	l, _ := newLimiter(0)
	for range 5 {
		allow(t, l, "login:ip:203.0.113.7", fiveInAMinute)
	}

	assert.False(t, allow(t, l, "login:ip:203.0.113.7", fiveInAMinute).Allowed)
	assert.True(t, allow(t, l, "login:ip:203.0.113.8", fiveInAMinute).Allowed, "another address has its own budget")
}

// Check is for limits that count failures only: it asks without spending.
func TestRateLimiter_CheckDoesNotCount(t *testing.T) {
	l, _ := newLimiter(0)
	for range 20 {
		d, err := l.Check(context.Background(), "k", fiveInAMinute)
		require.NoError(t, err)
		assert.True(t, d.Allowed)
	}

	for range 5 {
		assert.True(t, allow(t, l, "k", fiveInAMinute).Allowed, "twenty checks used nothing")
	}
	d, err := l.Check(context.Background(), "k", fiveInAMinute)
	require.NoError(t, err)
	assert.False(t, d.Allowed, "once the events are used up, a check says so")
	assert.Positive(t, d.RetryAfter)
}

// A rule that allows nothing is a mistake in the configuration; it must not shut everybody out.
func TestRateLimiter_ARuleThatMakesNoSenseAllowsEverything(t *testing.T) {
	l, _ := newLimiter(0)

	for _, rule := range []port.RateRule{{}, {Requests: 0, Window: time.Minute}, {Requests: 5, Window: 0}, {Requests: -1, Window: time.Minute}} {
		assert.True(t, allow(t, l, "k", rule).Allowed, "%+v", rule)
	}
}

// =============================================================================
// Memory: the map is bounded, and many callers at once are counted exactly
// =============================================================================

func TestRateLimiter_RemembersNoMoreKeysThanItsCapacity(t *testing.T) {
	l, _ := newLimiter(100)

	for i := range 10_000 {
		allow(t, l, fmt.Sprintf("ip:%d", i), fiveInAMinute)
	}

	assert.LessOrEqual(t, len(l.buckets), 100, "a flood of new keys cannot grow the map")
}

// A key that has been quiet long enough has refilled completely and remembers nothing, so it is the one given up.
func TestRateLimiter_GivesUpAFullyRefilledKeyBeforeAnActiveOne(t *testing.T) {
	l, clock := newLimiter(2)
	allow(t, l, "quiet", fiveInAMinute)
	clock.Advance(2 * time.Minute) // the quiet key is full again
	for range 5 {
		allow(t, l, "busy", fiveInAMinute)
	}

	allow(t, l, "new", fiveInAMinute)

	_, quietKept := l.buckets["quiet"]
	_, busyKept := l.buckets["busy"]
	assert.False(t, quietKept)
	assert.True(t, busyKept, "a key that is being limited right now keeps its count")
}

func TestRateLimiter_OfManyRequestsAtOnceExactlyTheBurstIsAllowed(t *testing.T) {
	l, _ := newLimiter(0)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d, err := l.Allow(context.Background(), "k", fiveInAMinute); err == nil && d.Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(5), allowed.Load())
}
