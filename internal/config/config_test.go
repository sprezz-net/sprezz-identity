package config

import (
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/ilyakaznacheev/cleanenv"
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

// =============================================================================
// HTTP server: no client may be allowed to take for ever
// =============================================================================

func goodServer() HTTPServerConfig {
	return HTTPServerConfig{
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10, ShutdownTimeout: 15 * time.Second,
		MaxBodyBytes: 64 << 10, MaxOAuthBodyBytes: 64 << 10, MaxRegistrationBodyBytes: 64 << 10, MaxFormBodyBytes: 16 << 10,
		MaxAdminBodyBytes: 256 << 10, MaxFormFields: 200,
	}
}

// The defaults are the ones written in the struct tags; a LoadConfig-free way to read them is to parse the tags.
func TestHTTPServer_TheDefaultsAreValid(t *testing.T) {
	require.NoError(t, goodServer().validate())
}

func TestHTTPServer_TheTagsGiveTheDocumentedDefaults(t *testing.T) {
	var c Config
	require.NoError(t, cleanenv.ReadEnv(&c)) // no yaml, no environment: only the env-default tags apply

	assert.Equal(t, 10*time.Second, c.HTTPServer.ReadHeaderTimeout)
	assert.Equal(t, 30*time.Second, c.HTTPServer.ReadTimeout)
	assert.Equal(t, 60*time.Second, c.HTTPServer.WriteTimeout)
	assert.Equal(t, 120*time.Second, c.HTTPServer.IdleTimeout)
	assert.Equal(t, 64<<10, c.HTTPServer.MaxHeaderBytes)
	assert.Equal(t, 15*time.Second, c.HTTPServer.ShutdownTimeout)
	assert.Equal(t, int64(64<<10), c.HTTPServer.MaxBodyBytes)
	assert.Equal(t, int64(64<<10), c.HTTPServer.MaxOAuthBodyBytes)
	assert.Equal(t, int64(64<<10), c.HTTPServer.MaxRegistrationBodyBytes)
	assert.Equal(t, int64(16<<10), c.HTTPServer.MaxFormBodyBytes)
	assert.Equal(t, int64(256<<10), c.HTTPServer.MaxAdminBodyBytes)
	assert.Equal(t, 200, c.HTTPServer.MaxFormFields)
	assert.NoError(t, c.HTTPServer.validate(), "and they pass their own checks")
}

func TestHTTPServer_AnEnvironmentVariableOverridesTheDefault(t *testing.T) {
	t.Setenv("HTTP_IDLE_TIMEOUT", "45s")
	t.Setenv("HTTP_READ_HEADER_TIMEOUT", "3s")
	var c Config

	require.NoError(t, cleanenv.ReadEnv(&c))

	assert.Equal(t, 45*time.Second, c.HTTPServer.IdleTimeout)
	assert.Equal(t, 3*time.Second, c.HTTPServer.ReadHeaderTimeout)
}

// A zero is the dangerous value: net/http reads it as no limit.
func TestHTTPServer_ZeroOrNegativeDurationsAreRefused(t *testing.T) {
	fields := map[string]func(c *HTTPServerConfig, d time.Duration){
		"read_header_timeout": func(c *HTTPServerConfig, d time.Duration) { c.ReadHeaderTimeout = d },
		"read_timeout":        func(c *HTTPServerConfig, d time.Duration) { c.ReadTimeout = d },
		"write_timeout":       func(c *HTTPServerConfig, d time.Duration) { c.WriteTimeout = d },
		"idle_timeout":        func(c *HTTPServerConfig, d time.Duration) { c.IdleTimeout = d },
		"shutdown_timeout":    func(c *HTTPServerConfig, d time.Duration) { c.ShutdownTimeout = d },
	}
	for name, set := range fields {
		for _, d := range []time.Duration{0, -time.Second} {
			t.Run(name+"="+d.String(), func(t *testing.T) {
				c := goodServer()
				set(&c, d)

				err := c.validate()

				require.Error(t, err)
				assert.Contains(t, err.Error(), name)
			})
		}
	}
}

func TestHTTPServer_TheTimeoutsMustBeInOrder(t *testing.T) {
	headerAfterBody := goodServer()
	headerAfterBody.ReadHeaderTimeout = 45 * time.Second // longer than read_timeout (30s)
	bodyAfterAnswer := goodServer()
	bodyAfterAnswer.ReadTimeout = 90 * time.Second // longer than write_timeout (60s)

	assert.ErrorContains(t, headerAfterBody.validate(), "read_header_timeout")
	assert.ErrorContains(t, bodyAfterAnswer.validate(), "read_timeout")

	equal := goodServer()
	equal.ReadHeaderTimeout, equal.ReadTimeout, equal.WriteTimeout = 30*time.Second, 30*time.Second, 30*time.Second
	assert.NoError(t, equal.validate(), "equal values are in order")
}

func TestHTTPServer_TheHeaderLimitMustFitARealRequest(t *testing.T) {
	toSmall := goodServer()
	toSmall.MaxHeaderBytes = 1024
	none := goodServer()
	none.MaxHeaderBytes = 0

	assert.Error(t, toSmall.validate())
	assert.Error(t, none.validate(), "zero would fall back to the 1 MiB default of net/http")
	atLimit := goodServer()
	atLimit.MaxHeaderBytes = minHeaderBytes
	assert.NoError(t, atLimit.validate())
}

// =============================================================================
// HTTP server: how much a client may send
// =============================================================================

func TestHTTPServer_BodyLimitsReachTheAdapterPerClass(t *testing.T) {
	limits := goodServer().BodyLimits()

	assert.Equal(t, int64(64<<10), limits.For(port.BodyClassOAuth))
	assert.Equal(t, int64(64<<10), limits.For(port.BodyClassRegistration))
	assert.Equal(t, int64(16<<10), limits.For(port.BodyClassForm))
	assert.Equal(t, int64(256<<10), limits.For(port.BodyClassAdmin))
	assert.Equal(t, int64(64<<10), limits.For(port.BodyClassDefault))
	assert.Equal(t, 200, limits.MaxFormFields)
}

// Zero is the dangerous value in both directions: to a reader it means nothing may be sent, and an unset limit that is
// passed on as zero would be read as no limit by code that treats zero that way. Either way it is a mistake to refuse.
func TestHTTPServer_ABodyLimitThatIsMissingTooSmallOrTooLargeIsRefused(t *testing.T) {
	fields := map[string]func(c *HTTPServerConfig, v int64){
		"max_body_bytes":              func(c *HTTPServerConfig, v int64) { c.MaxBodyBytes = v },
		"max_oauth_body_bytes":        func(c *HTTPServerConfig, v int64) { c.MaxOAuthBodyBytes = v },
		"max_registration_body_bytes": func(c *HTTPServerConfig, v int64) { c.MaxRegistrationBodyBytes = v },
		"max_form_body_bytes":         func(c *HTTPServerConfig, v int64) { c.MaxFormBodyBytes = v },
		"max_admin_body_bytes":        func(c *HTTPServerConfig, v int64) { c.MaxAdminBodyBytes = v },
	}
	for name, set := range fields {
		for label, v := range map[string]int64{"zero": 0, "negative": -1, "under a kilobyte": 1023, "over 10 MiB": 10<<20 + 1} {
			t.Run(name+"/"+label, func(t *testing.T) {
				c := goodServer()
				set(&c, v)

				err := c.validate()

				require.Error(t, err)
				assert.Contains(t, err.Error(), name)
			})
		}
		t.Run(name+"/the bounds themselves", func(t *testing.T) {
			for _, v := range []int64{1 << 10, 10 << 20} {
				c := goodServer()
				set(&c, v)
				assert.NoError(t, c.validate(), "%d", v)
			}
		})
	}
}

func TestHTTPServer_TheFieldLimitMustBePositiveAndReasonable(t *testing.T) {
	for _, n := range []int{0, -1, 10001} {
		c := goodServer()
		c.MaxFormFields = n

		assert.ErrorContains(t, c.validate(), "max_form_fields", "%d", n)
	}
	c := goodServer()
	c.MaxFormFields = 1
	assert.NoError(t, c.validate())
}

func TestHTTPServer_TheBodyLimitsCanBeSetFromTheEnvironment(t *testing.T) {
	t.Setenv("HTTP_MAX_OAUTH_BODY_BYTES", "131072")
	t.Setenv("HTTP_MAX_FORM_FIELDS", "50")
	var c Config

	require.NoError(t, cleanenv.ReadEnv(&c))

	assert.Equal(t, int64(131072), c.HTTPServer.MaxOAuthBodyBytes)
	assert.Equal(t, 50, c.HTTPServer.MaxFormFields)
}
