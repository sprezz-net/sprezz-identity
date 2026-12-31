package config

import (
	"flag"
	"fmt"
	"os"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/pkg/masterkey"

	"github.com/ilyakaznacheev/cleanenv"
)

type DatabaseConfig struct {
	Host             string        `yaml:"host" env:"POSTGRES_HOST" env-default:"localhost"`
	Port             string        `yaml:"port" env:"POSTGRES_PORT" env-default:"5433"`
	User             string        `yaml:"user" env:"POSTGRES_USER" env-default:"sprezz_user"`
	Password         string        `yaml:"password" env:"POSTGRES_PASSWORD"`
	DBName           string        `yaml:"dbname" env:"POSTGRES_DB" env-default:"sprezz"`
	SSLMode          string        `yaml:"sslmode" env:"POSTGRES_SSLMODE" env-default:"disable"`
	StatementTimeout time.Duration `yaml:"statement_timeout" env:"POSTGRES_STATEMENT_TIMEOUT" env-default:"5s"`
	// AuditMaintenanceURL is the connection string of the database role that owns the audit trail and creates and drops its
	// partitions. The role of the server cannot change the trail, so that a compromised server cannot erase its traces.
	// Required outside the local profile; in the local profile the main connection is used.
	AuditMaintenanceURL string `yaml:"audit_maintenance_url" env:"AUDIT_MAINTENANCE_URL"`
}

type IdentityServerConfig struct {
	AdminTenantDomain    string        `yaml:"admin_tenant_domain" env:"ADMIN_TENANT_DOMAIN" env-default:"localhost:8100"`
	TokenPruningInterval time.Duration `yaml:"token_pruning_interval" env:"TOKEN_PRUNING_INTERVAL" env-default:"15m"`
	KeyRotationInterval  time.Duration `yaml:"key_rotation_interval" env:"KEY_ROTATION_INTERVAL" env-default:"24h"`
	// KeyMaintenanceInterval is how often every node looks for keys to stage, to start signing with and to retire. A staged
	// key starts signing at most this long after its time, so it stays well under the lead time.
	KeyMaintenanceInterval time.Duration `yaml:"key_maintenance_interval" env:"KEY_MAINTENANCE_INTERVAL" env-default:"1m"`
	// KeyLeadTime is how long the next signing key is published before it starts signing. Clients keep a copy of the
	// published keys (the JWKS endpoint says they may for up to JWKSCacheMaxAge), so a key that signed the moment it was
	// published would sign tokens that clients holding a copy cannot verify yet.
	KeyLeadTime time.Duration `yaml:"key_lead_time" env:"KEY_LEAD_TIME" env-default:"15m"`
	// KeyRetention is how long a signing key keeps verifying after a rotation demoted it. Tokens it signed stay valid
	// for that long, and after it the key leaves the published key set.
	KeyRetention time.Duration `yaml:"key_retention" env:"KEY_RETENTION" env-default:"72h"`

	// Browser sign-in sessions. The administrative partition has its own, shorter limits.
	SessionAbsoluteLifetime      time.Duration `yaml:"session_absolute_lifetime" env:"SESSION_ABSOLUTE_LIFETIME" env-default:"24h"`
	SessionIdleTimeout           time.Duration `yaml:"session_idle_timeout" env:"SESSION_IDLE_TIMEOUT" env-default:"8h"`
	AdminSessionAbsoluteLifetime time.Duration `yaml:"admin_session_absolute_lifetime" env:"ADMIN_SESSION_ABSOLUTE_LIFETIME" env-default:"8h"`
	AdminSessionIdleTimeout      time.Duration `yaml:"admin_session_idle_timeout" env:"ADMIN_SESSION_IDLE_TIMEOUT" env-default:"1h"`

	RateLimit RateLimitConfig `yaml:"rate_limit"`
}

// AuditConfig says how long the audit trail is kept (docs/architecture_blueprint.md section 8.12). Events are stored in
// monthly partitions and a partition is dropped when all of it is older than the retention of its class, so an event is
// kept up to a month longer than written here.
type AuditConfig struct {
	// RetentionStandard is how long administration, key, lockout and token events are kept.
	RetentionStandard time.Duration `yaml:"retention_standard" env:"AUDIT_RETENTION_STANDARD" env-default:"9600h"` // 400 days
	// RetentionNoisy is how long the events an attacker can repeat at will (refused requests, failed sign-ons) are kept.
	RetentionNoisy time.Duration `yaml:"retention_noisy" env:"AUDIT_RETENTION_NOISY" env-default:"2160h"` // 90 days
	// MaintainInterval is how often every node looks for partitions to create and to drop.
	MaintainInterval time.Duration `yaml:"maintain_interval" env:"AUDIT_MAINTAIN_INTERVAL" env-default:"6h"`
	// PartitionsAhead is how many months ahead the partitions are made, so that a few missed runs do not stop the trail.
	PartitionsAhead int `yaml:"partitions_ahead" env:"AUDIT_PARTITIONS_AHEAD" env-default:"3"`
}

// RateLimitConfig sets the limits on what an attacker can try again and again. Rules read "requests per window"; leave
// one out for its default. The counters live in the memory of each node, so with several nodes set Nodes to their number
// and every rule is divided by it, which keeps the limit about what is written here when the load is spread evenly.
type RateLimitConfig struct {
	// Enabled defaults to on, except in the local profile.
	Enabled *bool `yaml:"enabled" env:"RATE_LIMIT_ENABLED"`
	// Nodes is how many copies of the server run behind the balancer.
	Nodes int `yaml:"nodes" env:"RATE_LIMIT_NODES" env-default:"1"`
	// TrustedProxies moved to http_server.trusted_proxies, because what a proxy says is believed for more than the
	// address of a client. It is read only to be refused, with a message that says where it went.
	TrustedProxies []string `yaml:"trusted_proxies" env:"RATE_LIMIT_TRUSTED_PROXIES" env-separator:","`

	Login             RateRuleConfig `yaml:"login"`
	LoginAccount      RateRuleConfig `yaml:"login_account"`
	Signup            RateRuleConfig `yaml:"signup"`
	Register          RateRuleConfig `yaml:"register"`
	ClientAuthFailure RateRuleConfig `yaml:"client_auth_failure"`
	SessionStart      RateRuleConfig `yaml:"session_start"`
	Password          RateRuleConfig `yaml:"password"`
	Oversized         RateRuleConfig `yaml:"oversized_request"`
	UnknownHost       RateRuleConfig `yaml:"unknown_host"`
}

// RateRuleConfig is one rule as written in the configuration.
type RateRuleConfig struct {
	Requests int           `yaml:"requests"`
	Window   time.Duration `yaml:"window"`
	Burst    int           `yaml:"burst"`
}

type Config struct {
	AppEnv         string               `yaml:"app_env" env:"APP_ENV" env-default:"production"`
	Port           string               `yaml:"port" env:"PORT" env-default:"8080"`
	LogLevel       string               `yaml:"log_level" env:"LOG_LEVEL" env-default:"info"`
	HTTPServer     HTTPServerConfig     `yaml:"http_server"`
	Database       DatabaseConfig       `yaml:"database"`
	IdentityServer IdentityServerConfig `yaml:"identity_server"`
	Audit          AuditConfig          `yaml:"audit"`
	DatabaseURL    string               `env:"DATABASE_URL"`
	MasterKey      string               `yaml:"master_key" env:"SPREZZ_MASTER_KEY"`
	// MasterKeyPrevious is the master key that SPREZZ_MASTER_KEY replaces. It is set only while the data encryption keys
	// are being wrapped with the new key (the rekey command), and removed after. Same format as the master key.
	MasterKeyPrevious string `yaml:"master_key_previous" env:"SPREZZ_MASTER_KEY_PREVIOUS"`
}

// GetDSN dynamically builds the connection string or prioritizes a raw DATABASE_URL override.
func (c *Config) GetDSN() string {
	if c.DatabaseURL != "" {
		return c.DatabaseURL
	}
	return fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s",
		c.Database.User,
		c.Database.Password,
		c.Database.Host,
		c.Database.Port,
		c.Database.DBName,
		c.Database.SSLMode,
	)
}

// DefaultProfile is what the server runs as when nothing says otherwise. It is production, so that a deployment which
// forgets to name its environment gets secure cookies, rate limiting and HSTS, and not the relaxed rules of a developer's
// machine. Developing locally takes -env=local or APP_ENV=local.
const DefaultProfile = "production"

// profileOf picks the profile: the flag first, then the environment variable, then DefaultProfile.
func profileOf(flag, env string) string {
	switch {
	case flag != "":
		return flag
	case env != "":
		return env
	}
	return DefaultProfile
}

// LoadConfig parses the command line of the process, reads the targeted YAML file, and applies system environment
// overrides. It uses the global flag set, so the arguments that follow the flags (the name of a command) are left in
// flag.Args().
func LoadConfig() (*Config, error) {
	return loadConfig(flag.CommandLine, os.Args[1:])
}

// loadConfig is LoadConfig for a flag set and arguments that are given, which is what lets a test call it more than once.
func loadConfig(fs *flag.FlagSet, args []string) (*Config, error) {
	var cfg Config

	// 1. Check for command-line parameter first (-env=production)
	var envFlag string
	fs.StringVar(&envFlag, "env", "", "Target environment profile (e.g. local, dev, production)")
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("invalid command line: %w", err)
	}

	// 2. Fall back to the APP_ENV environment variable if the CLI flag is blank, and to production if that is blank too
	targetEnv := profileOf(envFlag, os.Getenv("APP_ENV"))

	// Construct the canonical YAML file path name.
	yamlPath := fmt.Sprintf("%s.yaml", targetEnv)

	// 3. Execute CleanEnv hierarchy processing:
	// It reads the yaml file first, then scans active environment variables to override values.
	if _, err := os.Stat(yamlPath); err == nil {
		if err := cleanenv.ReadConfig(yamlPath, &cfg); err != nil {
			return nil, fmt.Errorf("failed to process config file %s: %w", yamlPath, err)
		}
	} else {
		// If the specific file is missing, fallback to scanning environment variables directly.
		if err := cleanenv.ReadEnv(&cfg); err != nil {
			return nil, fmt.Errorf("failed to process system environment fields: %w", err)
		}
	}

	// Force ensure cfg.AppEnv matches the true loaded profile path context explicitly
	// This makes any manual trimming down-funnel in your HTTP/Crypto adapters completely redundant.
	cfg.AppEnv = targetEnv

	// 4. Assert core cryptographic safety rules established in the Sprezz-IDP spec.
	if cfg.Database.Password == "" && cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("invalid configuration: either POSTGRES_PASSWORD or DATABASE_URL must be explicitly set")
	}

	if err := cfg.IdentityServer.validateKeyRetention(); err != nil {
		return nil, err
	}
	if err := cfg.IdentityServer.validateKeyLeadTime(); err != nil {
		return nil, err
	}
	if err := cfg.IdentityServer.RateLimit.validate(); err != nil {
		return nil, err
	}
	if err := cfg.HTTPServer.validate(); err != nil {
		return nil, err
	}
	if err := cfg.validateAudit(); err != nil {
		return nil, err
	}

	if err := cfg.validateMasterKeys(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// validateMasterKeys refuses a master key, or a previous one, that is not a prefixed 32-byte random-looking key, and a
// previous key that is the current one. The server does not start with either.
func (c *Config) validateMasterKeys() error {
	current, err := masterkey.Parse(c.MasterKey)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if _, err := masterkey.ParsePrevious(c.MasterKeyPrevious, current); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	return nil
}

// validateKeyRetention refuses a retention that would cut off tokens that are still valid. A key demoted at one moment
// signed tokens that live as long as the longest signed token, and the ID token of a browser session is still used as a
// logout hint until that session ends, so the retention must cover both.
func (c IdentityServerConfig) validateKeyRetention() error {
	needed := max(model.MaxSignedTokenLifetime, c.SessionAbsoluteLifetime, c.AdminSessionAbsoluteLifetime)
	if c.KeyRetention < needed {
		return fmt.Errorf("invalid configuration: key_retention (%s) must be at least %s, the longest a token or a session signed by a retired key can still be in use", c.KeyRetention, needed)
	}
	return nil
}

// validateKeyLeadTime refuses a lead time shorter than the time clients may keep a copy of the published keys, which is
// what the lead time is for, and a rotation interval that leaves no time for it.
func (c IdentityServerConfig) validateKeyLeadTime() error {
	if c.KeyLeadTime < model.JWKSCacheMaxAge {
		return fmt.Errorf("invalid configuration: key_lead_time (%s) must be at least %s, how long clients may cache the published keys", c.KeyLeadTime, model.JWKSCacheMaxAge)
	}
	if c.KeyMaintenanceInterval <= 0 || c.KeyMaintenanceInterval >= c.KeyLeadTime {
		return fmt.Errorf("invalid configuration: key_maintenance_interval (%s) must be positive and shorter than key_lead_time (%s)", c.KeyMaintenanceInterval, c.KeyLeadTime)
	}
	if c.KeyRotationInterval <= c.KeyLeadTime {
		return fmt.Errorf("invalid configuration: key_rotation_interval (%s) must be longer than key_lead_time (%s)", c.KeyRotationInterval, c.KeyLeadTime)
	}
	return nil
}

// LocalProfile is the profile of a developer's machine, where the relaxed rules apply.
const LocalProfile = "local"

// validateAudit refuses a retention that keeps evidence too briefly, and a server that has no role to maintain the audit
// trail with (outside the local profile): without it no partition is made, and the trail stops when the last one ends.
func (c *Config) validateAudit() error {
	a := c.Audit
	if a.RetentionStandard < model.MinAuditRetention || a.RetentionNoisy < model.MinAuditRetention {
		return fmt.Errorf("invalid configuration: audit.retention_standard (%s) and audit.retention_noisy (%s) must be at least %s", a.RetentionStandard, a.RetentionNoisy, model.MinAuditRetention)
	}
	if a.RetentionNoisy > a.RetentionStandard {
		return fmt.Errorf("invalid configuration: audit.retention_noisy (%s) must not be longer than audit.retention_standard (%s)", a.RetentionNoisy, a.RetentionStandard)
	}
	if a.MaintainInterval <= 0 || a.MaintainInterval > 24*time.Hour {
		return fmt.Errorf("invalid configuration: audit.maintain_interval (%s) must be positive and at most 24h", a.MaintainInterval)
	}
	if a.PartitionsAhead < 1 {
		return fmt.Errorf("invalid configuration: audit.partitions_ahead (%d) must be at least 1", a.PartitionsAhead)
	}
	if c.AppEnv != LocalProfile && c.Database.AuditMaintenanceURL == "" {
		return fmt.Errorf("invalid configuration: database.audit_maintenance_url (AUDIT_MAINTENANCE_URL) must be set outside the local profile: it is the database role that creates and drops the partitions of the audit trail (docs/architecture_blueprint.md section 8.12)")
	}
	return nil
}
