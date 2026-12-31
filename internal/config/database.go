package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// DatabaseConfig says how to connect to PostgreSQL, as two database roles.
//
// The main connection is what the server runs on. The owner connection is the role that owns the tables: it runs the
// migrations and creates and drops the partitions of the audit trail, so the role of the server needs neither right and a
// compromised server cannot erase its traces (docs/architecture_blueprint.md section 8.12.4).
//
// Each connection is either one URL, which wins, or its parts. The owner's parts are only a user and a password, laid over
// the main connection: the two roles talk to the same database.
type DatabaseConfig struct {
	// URL is the whole main connection. When set, Host to SSLMode are not read.
	URL      string `yaml:"url" env:"DATABASE_URL"`
	Host     string `yaml:"host" env:"POSTGRES_HOST" env-default:"localhost"`
	Port     string `yaml:"port" env:"POSTGRES_PORT" env-default:"5433"`
	User     string `yaml:"user" env:"POSTGRES_USER" env-default:"sprezz_user"`
	Password string `yaml:"password" env:"POSTGRES_PASSWORD"`
	DBName   string `yaml:"dbname" env:"POSTGRES_DB" env-default:"sprezz"`
	SSLMode  string `yaml:"sslmode" env:"POSTGRES_SSLMODE" env-default:"disable"`
	// StatementTimeout limits a statement of the main connection. The owner connection has none: creating and dropping
	// partitions can take longer than it.
	StatementTimeout time.Duration `yaml:"statement_timeout" env:"POSTGRES_STATEMENT_TIMEOUT" env-default:"5s"`

	// OwnerURL is the whole owner connection. When set, OwnerUser and OwnerPassword must not be.
	OwnerURL      string `yaml:"owner_url" env:"DATABASE_OWNER_URL"`
	OwnerUser     string `yaml:"owner_user" env:"POSTGRES_OWNER_USER"`
	OwnerPassword string `yaml:"owner_password" env:"POSTGRES_OWNER_PASSWORD"`
}

// DSN is the main connection: the URL when there is one, and otherwise the parts. The user and the password are escaped, so
// a password with an @, a : or a / makes a valid URL.
func (d DatabaseConfig) DSN() string {
	if d.URL != "" {
		return d.URL
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(d.User, d.Password),
		Host:     net.JoinHostPort(d.Host, d.Port),
		Path:     "/" + d.DBName,
		RawQuery: url.Values{"sslmode": {d.SSLMode}}.Encode(),
	}
	return u.String()
}

// HasOwner says whether an owner connection is configured, as a URL or as a user.
func (d DatabaseConfig) HasOwner() bool { return d.OwnerURL != "" || d.OwnerUser != "" }

// OwnerDSN is the owner connection: its URL when there is one, and otherwise the main connection with the user and the
// password of the owner, which keeps the host, the database and every parameter of the main one. It is empty without an
// owner. The second value is false when the main connection cannot be read.
func (d DatabaseConfig) OwnerDSN() (string, bool) {
	if d.OwnerURL != "" {
		return d.OwnerURL, true
	}
	if d.OwnerUser == "" {
		return "", true
	}
	u, err := url.Parse(d.DSN())
	if err != nil {
		return "", false
	}
	if d.OwnerPassword == "" {
		u.User = url.User(d.OwnerUser)
	} else {
		u.User = url.UserPassword(d.OwnerUser, d.OwnerPassword)
	}
	return u.String(), true
}

// validate refuses a database configuration that cannot work or that defeats the owner role. A message never holds a URL
// or a password: either may be a secret.
func (d DatabaseConfig) validate(profile string) error {
	main, err := parseConnection("DATABASE_URL", d.DSN())
	if err != nil {
		return err
	}
	if d.URL == "" && d.Password == "" {
		return errors.New("invalid configuration: either POSTGRES_PASSWORD or DATABASE_URL must be explicitly set")
	}
	if d.OwnerURL != "" && (d.OwnerUser != "" || d.OwnerPassword != "") {
		return errors.New("invalid configuration: DATABASE_OWNER_URL is set together with POSTGRES_OWNER_USER or POSTGRES_OWNER_PASSWORD, and the URL wins: set one of the two ways")
	}
	if d.OwnerPassword != "" && d.OwnerUser == "" {
		return errors.New("invalid configuration: POSTGRES_OWNER_PASSWORD is set without POSTGRES_OWNER_USER")
	}
	if !d.HasOwner() {
		if profile != LocalProfile {
			return errors.New("invalid configuration: an owner connection (DATABASE_OWNER_URL, or POSTGRES_OWNER_USER) must be set outside the local profile: the owner role runs the migrations and creates and drops the partitions of the audit trail, which the role of the server must not be able to (docs/architecture_blueprint.md section 8.12.4)")
		}
		return nil
	}
	dsn, ok := d.OwnerDSN()
	if !ok {
		return errors.New("invalid configuration: the owner connection cannot be derived, because the main connection cannot be read")
	}
	owner, err := parseConnection("DATABASE_OWNER_URL", dsn)
	if err != nil {
		return err
	}
	if owner.user == main.user {
		return errors.New("invalid configuration: the owner role must be another database role than the one of the server: with the same role the role split protects nothing (docs/architecture_blueprint.md section 8.12.4)")
	}
	if owner.database != main.database {
		return errors.New("invalid configuration: the owner connection and the main connection must name the same database")
	}
	return nil
}

type connection struct {
	user, database string
}

// parseConnection reads the parts of a connection string that the rules are about. name says which setting it came from;
// the string itself is never put in an error.
func parseConnection(name, dsn string) (connection, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return connection{}, fmt.Errorf("invalid configuration: %s is not a URL", name)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return connection{}, fmt.Errorf("invalid configuration: %s must be a postgres:// URL", name)
	}
	if u.Hostname() == "" {
		return connection{}, fmt.Errorf("invalid configuration: %s names no host", name)
	}
	return connection{user: u.User.Username(), database: strings.TrimPrefix(u.Path, "/")}, nil
}
