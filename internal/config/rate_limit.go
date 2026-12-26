package config

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"sprezz-identity/internal/domain/port"
)

// localProfile is the profile for a developer's machine, where limiting is off unless it is asked for: a test run or a
// reload loop signs in far more often than a person does.
const localProfile = "local"

// defaultRateRules are the limits when the configuration says nothing. They are per node-less total: Policy divides
// them by the number of nodes.
//
//   - Login by address is wide, because many people can share one address (an office, a mobile carrier); the lockout
//     of the account is what stops guessing one account. By address and account it is tight.
//   - Failed client authentication is limited, successful is not, so a busy client is never slowed by its own traffic.
var defaultRateRules = struct {
	Login, LoginAccount, Signup, Register, ClientAuthFailure, SessionStart, Password, Oversized port.RateRule
}{
	Login:             port.RateRule{Requests: 30, Window: 5 * time.Minute},
	LoginAccount:      port.RateRule{Requests: 10, Window: 15 * time.Minute},
	Signup:            port.RateRule{Requests: 10, Window: time.Hour},
	Register:          port.RateRule{Requests: 10, Window: time.Hour},
	ClientAuthFailure: port.RateRule{Requests: 20, Window: 5 * time.Minute},
	SessionStart:      port.RateRule{Requests: 60, Window: 5 * time.Minute},
	Password:          port.RateRule{Requests: 10, Window: 15 * time.Minute},
	Oversized:         port.RateRule{Requests: 20, Window: 5 * time.Minute},
}

// validate refuses what cannot work: a node count below one, a proxy that is not a network, a rule with a part missing.
func (c RateLimitConfig) validate() error {
	if c.Nodes < 1 {
		return fmt.Errorf("invalid configuration: rate_limit.nodes (%d) must be at least 1", c.Nodes)
	}
	for _, cidr := range c.TrustedProxies {
		if _, err := parseProxy(cidr); err != nil {
			return fmt.Errorf("invalid configuration: rate_limit.trusted_proxies entry %q: %w", cidr, err)
		}
	}
	rules := map[string]RateRuleConfig{
		"login": c.Login, "login_account": c.LoginAccount, "signup": c.Signup, "register": c.Register,
		"client_auth_failure": c.ClientAuthFailure, "session_start": c.SessionStart, "password": c.Password,
		"oversized_request": c.Oversized,
	}
	for name, r := range rules {
		if err := r.validate(name); err != nil {
			return err
		}
	}
	return nil
}

// validate accepts a rule that is left out entirely (the default applies) and a complete one, and refuses a half.
func (r RateRuleConfig) validate(name string) error {
	if r == (RateRuleConfig{}) {
		return nil
	}
	if r.Requests < 1 || r.Window <= 0 {
		return fmt.Errorf("invalid configuration: rate_limit.%s needs both requests (>= 1) and a window (> 0)", name)
	}
	if r.Burst < 0 {
		return fmt.Errorf("invalid configuration: rate_limit.%s burst must not be negative", name)
	}
	return nil
}

// parseProxy reads a network ("10.0.0.0/8") or a single address ("10.0.0.5"), IPv4 or IPv6.
func parseProxy(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// Policy turns the configuration into what the server uses: defaults filled in, every rule divided by the number of
// nodes, the proxies parsed. appEnv decides the default of Enabled.
func (c RateLimitConfig) Policy(appEnv string) (port.RateLimitPolicy, error) {
	if err := c.validate(); err != nil {
		return port.RateLimitPolicy{}, err
	}
	proxies := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, cidr := range c.TrustedProxies {
		if strings.TrimSpace(cidr) == "" {
			continue
		}
		p, err := parseProxy(cidr)
		if err != nil {
			return port.RateLimitPolicy{}, err
		}
		proxies = append(proxies, p.Masked())
	}

	enabled := appEnv != localProfile
	if c.Enabled != nil {
		enabled = *c.Enabled
	}
	rule := func(configured RateRuleConfig, def port.RateRule) port.RateRule {
		return perNode(configured.orDefault(def), c.Nodes)
	}
	return port.RateLimitPolicy{
		Enabled:           enabled,
		TrustedProxies:    proxies,
		Login:             rule(c.Login, defaultRateRules.Login),
		LoginAccount:      rule(c.LoginAccount, defaultRateRules.LoginAccount),
		Signup:            rule(c.Signup, defaultRateRules.Signup),
		Register:          rule(c.Register, defaultRateRules.Register),
		ClientAuthFailure: rule(c.ClientAuthFailure, defaultRateRules.ClientAuthFailure),
		SessionStart:      rule(c.SessionStart, defaultRateRules.SessionStart),
		Password:          rule(c.Password, defaultRateRules.Password),
		Oversized:         rule(c.Oversized, defaultRateRules.Oversized),
	}, nil
}

func (r RateRuleConfig) orDefault(def port.RateRule) port.RateRule {
	if r == (RateRuleConfig{}) {
		return def
	}
	return port.RateRule{Requests: r.Requests, Window: r.Window, Burst: r.Burst}
}

// perNode divides a rule by the number of nodes, never below one request, so that a rule counted separately on each
// node adds up to about the configured total. It is a fair share only when the balancer spreads clients evenly.
func perNode(rule port.RateRule, nodes int) port.RateRule {
	if nodes <= 1 {
		return rule
	}
	rule.Requests = max(1, rule.Requests/nodes)
	if rule.Burst > 0 {
		rule.Burst = max(1, rule.Burst/nodes)
	}
	return rule
}
