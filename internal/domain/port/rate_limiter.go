package port

import (
	"context"
	"net/netip"
	"time"
)

// RateRule is how often something may happen: Requests times per Window, with room for a burst of Burst at once.
type RateRule struct {
	Requests int
	Window   time.Duration
	// Burst is how many may happen at once before the rate applies. Zero means Requests.
	Burst int
}

// RateDecision is the answer of a limiter.
type RateDecision struct {
	Allowed bool
	// RetryAfter is how long until one more request is allowed; zero when this one was.
	RetryAfter time.Duration
}

// RateLimiter decides whether something that happens again and again (a login attempt, a failed client
// authentication) is allowed another time. A key names what is counted, for example "login:ip:203.0.113.7"; the keys
// are the caller's, so the limiter stays free of HTTP and of what is limited.
//
// An implementation that keeps its counters in memory counts per node: with N nodes the effective limit is up to N
// times the rule, which is why the configured rules are divided by the number of nodes.
type RateLimiter interface {
	// Allow counts one event for the key and reports whether it is within the rule.
	Allow(ctx context.Context, key string, rule RateRule) (RateDecision, error)
	// Check reports whether an event would be allowed, without counting it. It is for limits that count failures only:
	// check before the work, Allow after a failure.
	Check(ctx context.Context, key string, rule RateRule) (RateDecision, error)
}

// RateLimitPolicy is how every limited thing is limited, already divided by the number of nodes. A zero Requests in a
// rule is never present: the configuration fills in the defaults.
type RateLimitPolicy struct {
	// Enabled switches limiting on. When it is off nothing is counted and nothing is refused.
	Enabled bool
	// TrustedProxies are the networks of the reverse proxies in front of the server. The forwarding header of a request
	// is believed only when the connection comes from one of them; with none, the address of the connection is used.
	TrustedProxies []netip.Prefix

	// Login limits password submissions by address; LoginAccount by address and account together.
	Login        RateRule
	LoginAccount RateRule
	// Signup limits registrations through the sign-up page, and Register dynamic client registration, by address.
	Signup   RateRule
	Register RateRule
	// ClientAuthFailure limits failed client authentication, by address and client. Successes are not counted.
	ClientAuthFailure RateRule
	// SessionStart limits the requests that create a browser session row (a client sending no cookie makes one each
	// time), by address.
	SessionStart RateRule
	// Password limits password changes in the profile, by address.
	Password RateRule
	// Oversized limits requests the body gate refuses for their size or kind (a body or query over its limit, a multipart
	// form), by address. Past it the answer is 429 and not 413.
	Oversized RateRule
}
