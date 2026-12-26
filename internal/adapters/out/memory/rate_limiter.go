package memory

import (
	"context"
	"math"
	"sync"
	"time"

	"sprezz-identity/internal/domain/port"
)

// DefaultRateLimiterCapacity bounds how many keys one limiter remembers. Keys come from the network (an address, a
// client ID), so an attacker could otherwise grow the map without end.
const DefaultRateLimiterCapacity = 100_000

// bucket is the state of one key: how many events it can still take, and when that was last worked out.
type bucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter is the in-memory port.RateLimiter: a token bucket per key. It lives in the memory of one node, so its
// counts are not shared with other nodes and are gone after a restart; the caller divides the rules by the number of
// nodes. Memory is bounded: when the map is full, the buckets that have refilled completely (they remember nothing)
// are dropped, and if there are none the oldest key is.
type RateLimiter struct {
	mu       sync.Mutex
	clock    port.Clock
	capacity int
	buckets  map[string]*bucket
}

var _ port.RateLimiter = (*RateLimiter)(nil)

// NewRateLimiter returns a limiter that remembers at most capacity keys (DefaultRateLimiterCapacity when zero).
func NewRateLimiter(clock port.Clock, capacity int) *RateLimiter {
	if capacity <= 0 {
		capacity = DefaultRateLimiterCapacity
	}
	return &RateLimiter{clock: clock, capacity: capacity, buckets: make(map[string]*bucket)}
}

func burstOf(rule port.RateRule) float64 {
	if rule.Burst > 0 {
		return float64(rule.Burst)
	}
	return float64(rule.Requests)
}

// refillPerSecond is how many events the rule gives back each second.
func refillPerSecond(rule port.RateRule) float64 {
	return float64(rule.Requests) / rule.Window.Seconds()
}

func validRule(rule port.RateRule) bool {
	return rule.Requests > 0 && rule.Window > 0
}

// Allow counts one event for the key.
func (l *RateLimiter) Allow(_ context.Context, key string, rule port.RateRule) (port.RateDecision, error) {
	return l.decide(key, rule, true), nil
}

// Check reports what Allow would answer, without counting.
func (l *RateLimiter) Check(_ context.Context, key string, rule port.RateRule) (port.RateDecision, error) {
	return l.decide(key, rule, false), nil
}

func (l *RateLimiter) decide(key string, rule port.RateRule, count bool) port.RateDecision {
	if !validRule(rule) {
		// A rule that allows nothing is a misconfiguration; refusing every request would lock everyone out.
		return port.RateDecision{Allowed: true}
	}
	now := l.clock.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.refilled(key, rule, now)
	if b.tokens < 1 {
		wait := time.Duration(math.Ceil((1-b.tokens)/refillPerSecond(rule)*1000)) * time.Millisecond
		return port.RateDecision{Allowed: false, RetryAfter: wait}
	}
	if count {
		b.tokens--
	}
	return port.RateDecision{Allowed: true}
}

// refilled returns the bucket of the key, brought up to date. A key not seen before starts full.
func (l *RateLimiter) refilled(key string, rule port.RateRule, now time.Time) *bucket {
	burst := burstOf(rule)
	b, ok := l.buckets[key]
	if !ok {
		l.makeRoom(rule, now)
		b = &bucket{tokens: burst, last: now}
		l.buckets[key] = b
		return b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(burst, b.tokens+elapsed*refillPerSecond(rule))
	}
	b.last = now
	return b
}

// evictionSample is how many keys makeRoom looks at. Looking at all of them would make a flood of new keys cost a pass
// over the whole map each, which is the attack it is there to survive; a few random ones are enough to find a bucket
// that remembers little.
const evictionSample = 8

// makeRoom frees a slot when the map is full: among a small random sample of keys it drops one that has refilled
// completely (it remembers nothing), and otherwise the one least recently used.
func (l *RateLimiter) makeRoom(rule port.RateRule, now time.Time) {
	if len(l.buckets) < l.capacity {
		return
	}
	burst := burstOf(rule)
	var victim string
	var victimLast time.Time
	seen := 0
	for k, b := range l.buckets { // map order is random
		if b.tokens+now.Sub(b.last).Seconds()*refillPerSecond(rule) >= burst {
			delete(l.buckets, k)
			return
		}
		if seen == 0 || b.last.Before(victimLast) {
			victim, victimLast = k, b.last
		}
		if seen++; seen >= evictionSample {
			break
		}
	}
	delete(l.buckets, victim)
}
