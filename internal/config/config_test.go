package config

import (
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func serverConfig(retention time.Duration) IdentityServerConfig {
	return IdentityServerConfig{
		KeyRetention:                 retention,
		SessionAbsoluteLifetime:      24 * time.Hour,
		AdminSessionAbsoluteLifetime: 8 * time.Hour,
	}
}

// A retired key stops verifying, so the retention has to outlast everything it signed that can still be in use: a
// token lives up to a day, and the ID token of a browser session is a logout hint until the session ends.
func TestValidateKeyRetention(t *testing.T) {
	tests := map[string]struct {
		retention time.Duration
		ok        bool
	}{
		"the default of three days":                    {72 * time.Hour, true},
		"exactly the longest a token or session lives": {24 * time.Hour, true},
		"shorter than the longest token":               {12 * time.Hour, false},
		"nothing configured":                           {0, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := serverConfig(tc.retention).validateKeyRetention()

			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "key_retention")
		})
	}
}

func TestValidateKeyRetention_FollowsALongerSession(t *testing.T) {
	cfg := serverConfig(48 * time.Hour)
	cfg.SessionAbsoluteLifetime = 7 * 24 * time.Hour

	err := cfg.validateKeyRetention()

	require.Error(t, err, "a session of a week keeps its logout hint for a week")
	assert.Contains(t, err.Error(), "168h")
}

func leadTimeConfig(lead, maintenance, rotation time.Duration) IdentityServerConfig {
	return IdentityServerConfig{KeyLeadTime: lead, KeyMaintenanceInterval: maintenance, KeyRotationInterval: rotation}
}

// A new key is published before it signs for as long as clients may keep a copy of the published keys, or a client that
// has a copy meets tokens signed with a key it cannot verify yet.
func TestValidateKeyLeadTime(t *testing.T) {
	tests := map[string]struct {
		cfg     IdentityServerConfig
		wantErr string
	}{
		"the defaults":                           {leadTimeConfig(15*time.Minute, time.Minute, 24*time.Hour), ""},
		"exactly the cache lifetime":             {leadTimeConfig(model.JWKSCacheMaxAge, time.Minute, 24*time.Hour), ""},
		"shorter than the cache lifetime":        {leadTimeConfig(5*time.Minute, time.Minute, 24*time.Hour), "key_lead_time"},
		"no lead time":                           {leadTimeConfig(0, time.Minute, 24*time.Hour), "key_lead_time"},
		"the maintenance is as slow as the lead": {leadTimeConfig(15*time.Minute, 15*time.Minute, 24*time.Hour), "key_maintenance_interval"},
		"no maintenance interval":                {leadTimeConfig(15*time.Minute, 0, 24*time.Hour), "key_maintenance_interval"},
		"a rotation that leaves no time":         {leadTimeConfig(15*time.Minute, time.Minute, 10*time.Minute), "key_rotation_interval"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := tc.cfg.validateKeyLeadTime()

			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// =============================================================================
// Rate limiting: defaults, nodes and trusted proxies
// =============================================================================

func policyOf(t *testing.T, c RateLimitConfig, appEnv string) port.RateLimitPolicy {
	t.Helper()
	if c.Nodes == 0 {
		c.Nodes = 1
	}
	p, err := c.Policy(appEnv)
	require.NoError(t, err)
	return p
}

func TestRateLimit_IsOnInProductionAndOffLocally(t *testing.T) {
	assert.True(t, policyOf(t, RateLimitConfig{}, "production").Enabled)
	assert.False(t, policyOf(t, RateLimitConfig{}, "local").Enabled)
}

func TestRateLimit_AnExplicitSettingBeatsTheProfile(t *testing.T) {
	on, off := true, false

	assert.True(t, policyOf(t, RateLimitConfig{Enabled: &on}, "local").Enabled)
	assert.False(t, policyOf(t, RateLimitConfig{Enabled: &off}, "production").Enabled)
}

func TestRateLimit_AMissingRuleTakesItsDefaultAndAWrittenOneIsKept(t *testing.T) {
	p := policyOf(t, RateLimitConfig{Login: RateRuleConfig{Requests: 7, Window: time.Minute, Burst: 9}}, "production")

	assert.Equal(t, port.RateRule{Requests: 7, Window: time.Minute, Burst: 9}, p.Login)
	assert.Equal(t, defaultRateRules.LoginAccount, p.LoginAccount)
	assert.Equal(t, defaultRateRules.ClientAuthFailure, p.ClientAuthFailure)
}

// Counters are kept per node, so each node gets its share of the total.
func TestRateLimit_EveryRuleIsDividedByTheNumberOfNodes(t *testing.T) {
	one := policyOf(t, RateLimitConfig{Nodes: 1}, "production")
	two := policyOf(t, RateLimitConfig{Nodes: 2}, "production")
	four := policyOf(t, RateLimitConfig{Nodes: 4}, "production")

	assert.Equal(t, 30, one.Login.Requests)
	assert.Equal(t, 15, two.Login.Requests)
	assert.Equal(t, 7, four.Login.Requests)
	assert.Equal(t, one.Login.Window, two.Login.Window, "the window is not divided")
}

func TestRateLimit_ARuleNeverDropsBelowOneRequest(t *testing.T) {
	p := policyOf(t, RateLimitConfig{Nodes: 50, Login: RateRuleConfig{Requests: 3, Window: time.Minute, Burst: 4}}, "production")

	assert.Equal(t, 1, p.Login.Requests)
	assert.Equal(t, 1, p.Login.Burst)
}

func TestRateLimit_TrustedProxiesAreNetworksOrAddresses(t *testing.T) {
	p := policyOf(t, RateLimitConfig{TrustedProxies: []string{"10.0.0.0/8", "192.168.1.5", "fd00::/8", "2001:db8::1", " 172.16.0.0/12 "}}, "production")

	got := make([]string, 0, len(p.TrustedProxies))
	for _, prefix := range p.TrustedProxies {
		got = append(got, prefix.String())
	}
	assert.Equal(t, []string{"10.0.0.0/8", "192.168.1.5/32", "fd00::/8", "2001:db8::1/128", "172.16.0.0/12"}, got)
}

// By default no proxy is trusted, so the forwarding header of a request is never believed.
func TestRateLimit_NoProxyIsTrustedByDefault(t *testing.T) {
	assert.Empty(t, policyOf(t, RateLimitConfig{}, "production").TrustedProxies)
}

func TestRateLimit_RefusesWhatCannotWork(t *testing.T) {
	tests := map[string]RateLimitConfig{
		"no nodes":                {Nodes: 0},
		"negative nodes":          {Nodes: -1},
		"proxy that is not an ip": {Nodes: 1, TrustedProxies: []string{"not-an-ip"}},
		"proxy with a bad mask":   {Nodes: 1, TrustedProxies: []string{"10.0.0.0/99"}},
		"rule without a window":   {Nodes: 1, Login: RateRuleConfig{Requests: 5}},
		"rule without requests":   {Nodes: 1, Login: RateRuleConfig{Window: time.Minute}},
		"negative burst":          {Nodes: 1, Login: RateRuleConfig{Requests: 5, Window: time.Minute, Burst: -1}},
	}
	for name, c := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := c.Policy("production")

			assert.Error(t, err)
		})
	}
}
