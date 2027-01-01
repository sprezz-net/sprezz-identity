package config

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

// The calls of an authenticated client to introspection, revocation and userinfo are limited too, with a wide default for the one a
// resource server calls for every request it serves.
func TestRateLimit_TheEndpointsOfAClientHaveTheirOwnDefaults(t *testing.T) {
	p := policyOf(t, RateLimitConfig{}, "production")

	assert.Equal(t, port.RateRule{Requests: 600, Window: time.Minute}, p.Introspect)
	assert.Equal(t, port.RateRule{Requests: 120, Window: time.Minute}, p.Revoke)
	assert.Equal(t, port.RateRule{Requests: 120, Window: time.Minute}, p.UserInfo)
}

func TestRateLimit_TheEndpointsOfAClientCanBeSetAndAreDividedByTheNodes(t *testing.T) {
	p := policyOf(t, RateLimitConfig{
		Nodes:      4,
		Introspect: RateRuleConfig{Requests: 1000, Window: time.Minute, Burst: 200},
		Revoke:     RateRuleConfig{Requests: 40, Window: time.Hour},
	}, "production")

	assert.Equal(t, port.RateRule{Requests: 250, Window: time.Minute, Burst: 50}, p.Introspect)
	assert.Equal(t, port.RateRule{Requests: 10, Window: time.Hour}, p.Revoke)
	assert.Equal(t, 30, p.UserInfo.Requests, "and the one that is left out is its default, divided")
}

func TestRateLimit_AHalfWrittenRuleOfAnEndpointIsRefused(t *testing.T) {
	for name, c := range map[string]RateLimitConfig{
		"introspect": {Nodes: 1, Introspect: RateRuleConfig{Requests: 10}},
		"revoke":     {Nodes: 1, Revoke: RateRuleConfig{Window: time.Minute}},
		"userinfo":   {Nodes: 1, UserInfo: RateRuleConfig{Requests: 5, Window: time.Minute, Burst: -1}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := c.Policy("production")

			require.Error(t, err)
			assert.Contains(t, err.Error(), name)
		})
	}
}

// The proxies a reverse proxy is believed from live under http_server, because what it says is believed for more than the
// address of a client.
func TestHTTPServer_TrustedProxiesAreNetworksOrAddresses(t *testing.T) {
	c := goodServer()
	c.TrustedProxies = []string{"10.0.0.0/8", "192.168.1.5", "fd00::/8", "2001:db8::1", " 172.16.0.0/12 ", "", "10.1.2.3/8"}

	networks, err := c.ProxyNetworks()

	require.NoError(t, err)
	got := make([]string, 0, len(networks))
	for _, n := range networks {
		got = append(got, n.String())
	}
	assert.Equal(t, []string{"10.0.0.0/8", "192.168.1.5/32", "fd00::/8", "2001:db8::1/128", "172.16.0.0/12", "10.0.0.0/8"}, got,
		"a blank entry is skipped and a network is written by its first address")
}

// By default no proxy is trusted, so the forwarding headers of a request are never believed.
func TestHTTPServer_NoProxyIsTrustedByDefault(t *testing.T) {
	networks, err := goodServer().ProxyNetworks()

	require.NoError(t, err)
	assert.Empty(t, networks)
}

func TestHTTPServer_AProxyThatIsNotANetworkIsRefused(t *testing.T) {
	for name, entry := range map[string]string{"not an address": "not-an-ip", "a bad mask": "10.0.0.0/99", "a host name": "proxy.example.com", "a list in one entry": "10.0.0.1 10.0.0.2"} {
		t.Run(name, func(t *testing.T) {
			c := goodServer()
			c.TrustedProxies = []string{entry}

			err := c.validate()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "trusted_proxies")
		})
	}
}

// A config that still has the proxies under rate_limit fails at startup and says where they went, so that nobody runs
// without proxies they believe they set.
func TestRateLimit_TheOldProxyKeyIsRefusedAndSaysWhereItWent(t *testing.T) {
	_, err := RateLimitConfig{Nodes: 1, TrustedProxies: []string{"10.0.0.0/8"}}.Policy("production")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "http_server.trusted_proxies")
	assert.Contains(t, err.Error(), "HTTP_TRUSTED_PROXIES")
	assert.Contains(t, err.Error(), "rate_limit.trusted_proxies")
}

func TestRateLimit_TheOldProxyKeyIsRefusedByTheStartupCheckToo(t *testing.T) {
	require.Error(t, RateLimitConfig{Nodes: 1, TrustedProxies: []string{"10.0.0.0/8"}}.validate())
	require.NoError(t, RateLimitConfig{Nodes: 1}.validate())
}

func TestHTTPServer_HSTS(t *testing.T) {
	c := goodServer()
	c.HSTSMaxAge = 365 * 24 * time.Hour
	assert.Equal(t, "max-age=31536000", c.HSTSHeader())

	c.HSTSIncludeSubdomains = true
	assert.Equal(t, "max-age=31536000; includeSubDomains", c.HSTSHeader())

	c.HSTSMaxAge = 0
	assert.Empty(t, c.HSTSHeader(), "zero switches the header off, whatever else is set")

	c.HSTSMaxAge = -time.Second
	require.Error(t, c.validate(), "a negative age is a mistake, not an off switch")
}

func TestRateLimit_RefusesWhatCannotWork(t *testing.T) {
	tests := map[string]RateLimitConfig{
		"no nodes":              {Nodes: 0},
		"negative nodes":        {Nodes: -1},
		"rule without a window": {Nodes: 1, Login: RateRuleConfig{Requests: 5}},
		"rule without requests": {Nodes: 1, Login: RateRuleConfig{Window: time.Minute}},
		"negative burst":        {Nodes: 1, Login: RateRuleConfig{Requests: 5, Window: time.Minute, Burst: -1}},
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

// =============================================================================
// The profile: secure unless a developer says otherwise
// =============================================================================

func TestProfile_IsProductionWhenNothingSaysOtherwise(t *testing.T) {
	assert.Equal(t, "production", profileOf("", ""))
	assert.Equal(t, DefaultProfile, profileOf("", ""))
}

func TestProfile_TheFlagBeatsTheEnvironmentVariable(t *testing.T) {
	assert.Equal(t, "local", profileOf("local", "production"))
	assert.Equal(t, "staging", profileOf("staging", ""))
}

func TestProfile_TheEnvironmentVariableBeatsTheDefault(t *testing.T) {
	assert.Equal(t, "local", profileOf("", "local"))
}

// The struct tag is the second place a default lives; both have to say production, or a file-less start would differ from
// one that goes through LoadConfig.
func TestProfile_TheTagAndTheFunctionAgree(t *testing.T) {
	// The tag is the default only when the variable is not set at all (an empty value counts as set), and a developer's
	// .env, which make exports to the tests, sets it to local. t.Setenv registers the restore; the unset is for this test.
	t.Setenv("APP_ENV", "")
	require.NoError(t, os.Unsetenv("APP_ENV"))
	var c Config
	require.NoError(t, cleanenv.ReadEnv(&c))

	assert.Equal(t, DefaultProfile, c.AppEnv)
}

// Not being local is what switches the protections on, so the default must not be the local profile.
func TestProfile_TheDefaultTurnsTheProtectionsOn(t *testing.T) {
	assert.NotEqual(t, localProfile, DefaultProfile)
	assert.True(t, policyOf(t, RateLimitConfig{}, DefaultProfile).Enabled, "rate limiting is on by default")
}

const (
	currentMasterKey  = "hex:9d88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad"
	previousMasterKey = "hex:6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386"
)

func TestValidateMasterKeys_AKeyAlone(t *testing.T) {
	cfg := Config{MasterKey: currentMasterKey}

	assert.NoError(t, cfg.validateMasterKeys())
}

func TestValidateMasterKeys_ACurrentAndAPreviousKey(t *testing.T) {
	cfg := Config{MasterKey: currentMasterKey, MasterKeyPrevious: previousMasterKey}

	assert.NoError(t, cfg.validateMasterKeys())
}

func TestValidateMasterKeys_ARefusedCurrentKeyStopsTheServer(t *testing.T) {
	for name, key := range map[string]string{
		"missing":         "",
		"no prefix":       "9d88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad",
		"a passphrase":    "thisisa32byteplaintextsecretkey!",
		"not random":      "hex:" + strings.Repeat("ab", 32),
		"sixteen bytes":   "hex:9d88562a67da94a660f23940a788748e",
		"hex that is not": "hex:zz88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad",
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Config{MasterKey: key}).validateMasterKeys()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid configuration")
			assert.Contains(t, err.Error(), "SPREZZ_MASTER_KEY")
		})
	}
}

func TestValidateMasterKeys_ARefusedPreviousKeyStopsTheServerAndIsNamed(t *testing.T) {
	for name, previous := range map[string]string{
		"no prefix":     "6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386",
		"sixteen bytes": "hex:6ab237246d32cd2ae694256a9ad4dda0",
		"a passphrase":  "thisisa32byteplaintextsecretkey!",
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Config{MasterKey: currentMasterKey, MasterKeyPrevious: previous}).validateMasterKeys()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "SPREZZ_MASTER_KEY_PREVIOUS")
		})
	}
}

func TestValidateMasterKeys_ThePreviousKeyCannotBeTheCurrentOne(t *testing.T) {
	err := (&Config{MasterKey: currentMasterKey, MasterKeyPrevious: currentMasterKey}).validateMasterKeys()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "must differ")
}

func TestValidateMasterKeys_NeverPutsAKeyInTheError(t *testing.T) {
	err := (&Config{MasterKey: currentMasterKey, MasterKeyPrevious: "hex:" + currentMasterKey[4:36]}).validateMasterKeys()

	require.Error(t, err)
	assert.NotContains(t, err.Error(), currentMasterKey[4:])
}

// =============================================================================
// Loading: the command line, the file of the profile, the environment, and the checks that stop the server
// =============================================================================

// envNames are the environment variables the configuration reads, taken from its own struct tags so a new setting cannot
// be forgotten here.
func envNames(t reflect.Type, out *[]string) {
	for i := range t.NumField() {
		field := t.Field(i)
		if name := field.Tag.Get("env"); name != "" {
			*out = append(*out, name)
		}
		if field.Type.Kind() == reflect.Struct {
			envNames(field.Type, out)
		}
	}
}

// isolated runs a test in an empty directory with none of the settings in the environment: a developer's .env is exported
// to the tests, and local.yaml sits in the directory of the repository, and neither may decide what a test loads. An
// unset variable and an empty one differ to the loader (an empty one counts as set), so they are unset, not blanked.
func isolated(t *testing.T) string {
	t.Helper()
	var names []string
	envNames(reflect.TypeOf(Config{}), &names)
	for _, name := range names {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

// load is loadConfig on a flag set of its own, as the process does it with the command line it was started with.
func load(t *testing.T, args ...string) (*Config, *flag.FlagSet, error) {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(&strings.Builder{})
	cfg, err := loadConfig(fs, args)
	return cfg, fs, err
}

// validEnvironment is the least a server needs: a database password and a master key.
func validEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("POSTGRES_PASSWORD", "secret")
	t.Setenv("SPREZZ_MASTER_KEY", currentMasterKey)
	t.Setenv("POSTGRES_OWNER_USER", "sprezz_owner")
}

func TestLoadConfig_FromTheEnvironmentAloneItGivesTheDocumentedDefaults(t *testing.T) {
	isolated(t)
	validEnvironment(t)

	cfg, _, err := load(t)

	require.NoError(t, err)
	assert.Equal(t, DefaultProfile, cfg.AppEnv, "production unless something says otherwise")
	assert.Equal(t, "secret", cfg.Database.Password)
	assert.Equal(t, currentMasterKey, cfg.MasterKey)
	assert.Equal(t, "8080", cfg.Port)
	assert.Equal(t, 72*time.Hour, cfg.IdentityServer.KeyRetention)
}

func TestLoadConfig_TheProfileComesFromTheFlagThenTheVariableThenProduction(t *testing.T) {
	isolated(t)
	validEnvironment(t)

	cfg, _, err := load(t)
	require.NoError(t, err)
	assert.Equal(t, "production", cfg.AppEnv)

	t.Setenv("APP_ENV", "staging")
	cfg, _, err = load(t)
	require.NoError(t, err)
	assert.Equal(t, "staging", cfg.AppEnv)

	cfg, _, err = load(t, "-env=local")
	require.NoError(t, err)
	assert.Equal(t, "local", cfg.AppEnv, "the flag beats the variable")
}

func TestLoadConfig_TheFileOfTheProfileIsReadAndTheEnvironmentOverridesIt(t *testing.T) {
	dir := isolated(t)
	yaml := "log_level: debug\ndatabase:\n  password: from-file\n  host: filehost\n  owner_user: owner-from-file\nmaster_key: " + currentMasterKey + "\nidentity_server:\n  admin_tenant_domain: file.example.com\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "staging.yaml"), []byte(yaml), 0o600))
	t.Setenv("POSTGRES_HOST", "envhost")

	cfg, _, err := load(t, "-env=staging")

	require.NoError(t, err)
	assert.Equal(t, "debug", cfg.LogLevel, "from the file")
	assert.Equal(t, "from-file", cfg.Database.Password)
	assert.Equal(t, "file.example.com", cfg.IdentityServer.AdminTenantDomain)
	assert.Equal(t, "envhost", cfg.Database.Host, "the environment wins over the file")
	assert.Equal(t, "staging", cfg.AppEnv)
	assert.Equal(t, "owner-from-file", cfg.Database.OwnerUser)
}

func TestLoadConfig_TheFileOfAnotherProfileIsNotRead(t *testing.T) {
	dir := isolated(t)
	validEnvironment(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "local.yaml"), []byte("log_level: debug\n"), 0o600))

	cfg, _, err := load(t)

	require.NoError(t, err)
	assert.Equal(t, "info", cfg.LogLevel, "production reads production.yaml, which is not there")
}

func TestLoadConfig_WhatFollowsTheFlagsIsTheCommand(t *testing.T) {
	isolated(t)
	validEnvironment(t)

	_, fs, err := load(t, "-env=local", "rekey", "-apply")

	require.NoError(t, err)
	assert.Equal(t, []string{"rekey", "-apply"}, fs.Args(), "the first word that is not a flag ends the flags of the server")
}

func TestLoadConfig_RefusesWhatCannotStartAServer(t *testing.T) {
	cases := map[string]struct {
		setup   func(t *testing.T, dir string)
		args    []string
		message string
	}{
		"a flag it does not know": {args: []string{"-nonsense"}, message: "invalid command line"},
		"no database password and no URL": {setup: func(t *testing.T, _ string) {
			t.Setenv("POSTGRES_PASSWORD", "")
			require.NoError(t, os.Unsetenv("POSTGRES_PASSWORD"))
		}, message: "POSTGRES_PASSWORD or DATABASE_URL"},
		"a value of the wrong type in the environment": {setup: func(t *testing.T, _ string) {
			t.Setenv("HTTP_IDLE_TIMEOUT", "soon")
		}, message: "system environment"},
		"a file that is not yaml": {args: []string{"-env=broken"}, setup: func(t *testing.T, dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("log_level: [unclosed"), 0o600))
		}, message: "config file broken.yaml"},
		"a key retention that cuts off live tokens": {setup: func(t *testing.T, _ string) {
			t.Setenv("KEY_RETENTION", "1h")
		}, message: "key_retention"},
		"a lead time shorter than the key cache": {setup: func(t *testing.T, _ string) {
			t.Setenv("KEY_LEAD_TIME", "1m")
		}, message: "key_lead_time"},
		"a rate limit with no node": {setup: func(t *testing.T, _ string) {
			t.Setenv("RATE_LIMIT_NODES", "0")
		}, message: "rate_limit.nodes"},
		"a server timeout of zero": {setup: func(t *testing.T, _ string) {
			t.Setenv("HTTP_READ_TIMEOUT", "0s")
		}, message: "read_timeout"},
		"no owner connection": {setup: func(t *testing.T, _ string) {
			t.Setenv("POSTGRES_OWNER_USER", "")
			require.NoError(t, os.Unsetenv("POSTGRES_OWNER_USER"))
		}, message: "owner connection"},
		"an audit retention that is too short": {setup: func(t *testing.T, _ string) {
			t.Setenv("AUDIT_RETENTION_NOISY", "24h")
		}, message: "audit.retention_standard"},
		"noisy events kept longer than the others": {setup: func(t *testing.T, _ string) {
			t.Setenv("AUDIT_RETENTION_NOISY", "20000h")
		}, message: "must not be longer"},
		"a maintenance that never runs": {setup: func(t *testing.T, _ string) {
			t.Setenv("AUDIT_MAINTAIN_INTERVAL", "0s")
		}, message: "audit.maintain_interval"},
		"no partitions ahead": {setup: func(t *testing.T, _ string) {
			t.Setenv("AUDIT_PARTITIONS_AHEAD", "0")
		}, message: "audit.partitions_ahead"},
		"a master key that is not one": {setup: func(t *testing.T, _ string) {
			t.Setenv("SPREZZ_MASTER_KEY", "not-a-key")
		}, message: "SPREZZ_MASTER_KEY"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := isolated(t)
			validEnvironment(t)
			if tc.setup != nil {
				tc.setup(t, dir)
			}

			cfg, _, err := load(t, tc.args...)

			require.Error(t, err)
			assert.Nil(t, cfg, "a configuration that failed is not half returned")
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}

func TestLoadConfig_ARawDatabaseURLNeedsNoPassword(t *testing.T) {
	isolated(t)
	t.Setenv("SPREZZ_MASTER_KEY", currentMasterKey)
	t.Setenv("DATABASE_URL", "postgres://u:p@h:5432/d")
	t.Setenv("DATABASE_OWNER_URL", "postgres://m@h:5432/d")

	cfg, _, err := load(t)

	require.NoError(t, err)
	assert.Equal(t, "postgres://u:p@h:5432/d", cfg.Database.DSN())
}

// Neither a master key nor a previous one is ever part of what a refused configuration says.
func TestLoadConfig_ARefusedMasterKeyIsNotPrintedByTheLoader(t *testing.T) {
	isolated(t)
	validEnvironment(t)
	t.Setenv("SPREZZ_MASTER_KEY_PREVIOUS", "hex:"+strings.Repeat("cd", 32))

	_, _, err := load(t)

	require.Error(t, err)
	assert.NotContains(t, err.Error(), strings.Repeat("cd", 32))
	assert.NotContains(t, err.Error(), currentMasterKey[4:])
}

func TestLoadConfig_TheAuditRetentionDefaultsToFourHundredAndNinetyDays(t *testing.T) {
	isolated(t)
	validEnvironment(t)

	cfg, _, err := load(t)

	require.NoError(t, err)
	assert.Equal(t, 400*24*time.Hour, cfg.Audit.RetentionStandard)
	assert.Equal(t, 90*24*time.Hour, cfg.Audit.RetentionNoisy)
	assert.Equal(t, 6*time.Hour, cfg.Audit.MaintainInterval)
	assert.Equal(t, 3, cfg.Audit.PartitionsAhead)
}

// A developer's machine has one database role, so the main connection maintains the trail there.
func TestLoadConfig_TheLocalProfileNeedsNoMaintenanceRole(t *testing.T) {
	isolated(t)
	t.Setenv("POSTGRES_PASSWORD", "secret")
	t.Setenv("SPREZZ_MASTER_KEY", currentMasterKey)

	cfg, _, err := load(t, "-env=local")

	require.NoError(t, err)
	assert.False(t, cfg.Database.HasOwner())
}
