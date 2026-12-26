package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"sprezz-identity/internal/domain/port"
)

// minHeaderBytes is the smallest header limit that still fits a browser request: a few cookies, a DPoP proof and the
// usual headers add up to several kilobytes.
const minHeaderBytes = 4 << 10

// HTTPServerConfig bounds how long a client may take and how much it may send, so that a slow or hostile client cannot
// hold connections open and use up the server (slowloris).
//
// Every duration must be positive: in net/http a zero means no limit at all, which is exactly what this guards against,
// so a zero is refused instead of being passed on.
type HTTPServerConfig struct {
	// ReadHeaderTimeout is how long a client has to send the request line and headers. It is the defence against a client
	// that sends them a byte at a time.
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout" env:"HTTP_READ_HEADER_TIMEOUT" env-default:"10s"`
	// ReadTimeout is how long the whole request, body included, may take to arrive.
	ReadTimeout time.Duration `yaml:"read_timeout" env:"HTTP_READ_TIMEOUT" env-default:"30s"`
	// WriteTimeout is how long the server has, from the end of the request headers, to answer. It must outlast the slowest
	// handler: waiting up to two seconds for a hash slot, hashing, and a call to a federated provider (10 seconds).
	WriteTimeout time.Duration `yaml:"write_timeout" env:"HTTP_WRITE_TIMEOUT" env-default:"60s"`
	// IdleTimeout is how long a keep-alive connection may sit unused. Behind a reverse proxy keep it longer than the
	// proxy's own upstream keep-alive timeout (nginx: 60s), or the proxy can send a request down a connection this server
	// has just closed and the client sees a 502.
	IdleTimeout time.Duration `yaml:"idle_timeout" env:"HTTP_IDLE_TIMEOUT" env-default:"120s"`
	// MaxHeaderBytes caps the size of the request line and headers.
	MaxHeaderBytes int `yaml:"max_header_bytes" env:"HTTP_MAX_HEADER_BYTES" env-default:"65536"`
	// ShutdownTimeout is how long requests that are already being served have to finish after the server is told to stop
	// (SIGTERM, SIGINT), before the connections are closed.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout" env:"HTTP_SHUTDOWN_TIMEOUT" env-default:"15s"`

	// MaxBodyBytes is the largest request body of a route that none of the classes below names.
	MaxBodyBytes int64 `yaml:"max_body_bytes" env:"HTTP_MAX_BODY_BYTES" env-default:"65536"`
	// MaxOAuthBodyBytes is the largest body of the token, PAR, introspection, revocation and authorization endpoints.
	MaxOAuthBodyBytes int64 `yaml:"max_oauth_body_bytes" env:"HTTP_MAX_OAUTH_BODY_BYTES" env-default:"65536"`
	// MaxRegistrationBodyBytes is the largest dynamic client registration document.
	MaxRegistrationBodyBytes int64 `yaml:"max_registration_body_bytes" env:"HTTP_MAX_REGISTRATION_BODY_BYTES" env-default:"65536"`
	// MaxFormBodyBytes is the largest body of the public forms (sign in, sign up, profile).
	MaxFormBodyBytes int64 `yaml:"max_form_body_bytes" env:"HTTP_MAX_FORM_BODY_BYTES" env-default:"16384"`
	// MaxAdminBodyBytes is the largest body of the admin console, whose forms carry lists of URIs, scopes and audiences.
	// Behind a reverse proxy keep every one of these at or below its own limit (nginx: client_max_body_size, 1m).
	MaxAdminBodyBytes int64 `yaml:"max_admin_body_bytes" env:"HTTP_MAX_ADMIN_BODY_BYTES" env-default:"262144"`
	// MaxFormFields is how many fields a form or a query string may have.
	MaxFormFields int `yaml:"max_form_fields" env:"HTTP_MAX_FORM_FIELDS" env-default:"200"`

	// TrustedProxies are the networks or addresses of the reverse proxies in front of the server (for example
	// "10.0.0.0/8"). What a proxy says about a request, the address of the client in X-Forwarded-For and the scheme in
	// X-Forwarded-Proto, is believed only when the connection comes from one of them. Empty means nobody is trusted: the
	// address of the connection is used and both headers are ignored.
	TrustedProxies []string `yaml:"trusted_proxies" env:"HTTP_TRUSTED_PROXIES" env-separator:","`
	// HSTSMaxAge is how long a browser is told to use https only for this host (Strict-Transport-Security), outside the
	// local profile. Zero switches the header off. A browser keeps the rule for that long, so turn TLS off on a domain only
	// after it has run out.
	HSTSMaxAge time.Duration `yaml:"hsts_max_age" env:"HTTP_HSTS_MAX_AGE" env-default:"8760h"`
	// HSTSIncludeSubdomains extends the rule to every subdomain. It is off, because tenant domains can share a parent
	// domain with hosts that are not served by this server, and a host that only speaks http would be locked out.
	HSTSIncludeSubdomains bool `yaml:"hsts_include_subdomains" env:"HTTP_HSTS_INCLUDE_SUBDOMAINS"`
}

// Body limits that are refused as too large: a limit above this is no limit at the scale of one request in memory, which
// is what these settings exist to prevent. Go itself stops reading a form at 10 MiB.
const maxBodyLimit = 10 << 20

// minBodyLimit is the smallest limit that still fits the smallest form a client sends.
const minBodyLimit = 1 << 10

// BodyLimits turns the settings into what the HTTP adapter uses.
func (c HTTPServerConfig) BodyLimits() port.BodyLimits {
	return port.BodyLimits{
		Default: c.MaxBodyBytes, OAuth: c.MaxOAuthBodyBytes, Registration: c.MaxRegistrationBodyBytes,
		Form: c.MaxFormBodyBytes, Admin: c.MaxAdminBodyBytes, MaxFormFields: c.MaxFormFields,
	}
}

// validateBodyLimits refuses a limit that is missing, too small to carry a form, or so large it limits nothing.
func (c HTTPServerConfig) validateBodyLimits() error {
	limits := []struct {
		name  string
		value int64
	}{
		{"max_body_bytes", c.MaxBodyBytes}, {"max_oauth_body_bytes", c.MaxOAuthBodyBytes},
		{"max_registration_body_bytes", c.MaxRegistrationBodyBytes}, {"max_form_body_bytes", c.MaxFormBodyBytes},
		{"max_admin_body_bytes", c.MaxAdminBodyBytes},
	}
	for _, l := range limits {
		if l.value < minBodyLimit || l.value > maxBodyLimit {
			return fmt.Errorf("invalid configuration: http_server.%s (%d) must be between %d and %d bytes", l.name, l.value, minBodyLimit, maxBodyLimit)
		}
	}
	if c.MaxFormFields < 1 || c.MaxFormFields > 10000 {
		return fmt.Errorf("invalid configuration: http_server.max_form_fields (%d) must be between 1 and 10000", c.MaxFormFields)
	}
	return nil
}

// ProxyNetworks parses the trusted proxies. A network ("10.0.0.0/8") or a single address is accepted, IPv4 or IPv6, and an
// entry that is neither is an error, so a typo cannot silently trust nobody.
func (c HTTPServerConfig) ProxyNetworks() ([]netip.Prefix, error) {
	networks := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, raw := range c.TrustedProxies {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		n, err := parseProxy(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid configuration: http_server.trusted_proxies entry %q: %w", raw, err)
		}
		networks = append(networks, n.Masked())
	}
	return networks, nil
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

// HSTSHeader is the value of the Strict-Transport-Security header, or an empty string when there is none.
func (c HTTPServerConfig) HSTSHeader() string {
	if c.HSTSMaxAge <= 0 {
		return ""
	}
	value := "max-age=" + strconv.FormatInt(int64(c.HSTSMaxAge/time.Second), 10)
	if c.HSTSIncludeSubdomains {
		value += "; includeSubDomains"
	}
	return value
}

// validate refuses a setting that would leave the server open to a slow client or that cannot work.
func (c HTTPServerConfig) validate() error {
	durations := []struct {
		name  string
		value time.Duration
	}{
		{"read_header_timeout", c.ReadHeaderTimeout},
		{"read_timeout", c.ReadTimeout},
		{"write_timeout", c.WriteTimeout},
		{"idle_timeout", c.IdleTimeout},
		{"shutdown_timeout", c.ShutdownTimeout},
	}
	for _, d := range durations {
		if d.value <= 0 {
			return fmt.Errorf("invalid configuration: http_server.%s (%s) must be positive: zero would mean no limit", d.name, d.value)
		}
	}
	if c.MaxHeaderBytes < minHeaderBytes {
		return fmt.Errorf("invalid configuration: http_server.max_header_bytes (%d) must be at least %d", c.MaxHeaderBytes, minHeaderBytes)
	}
	// The headers are part of the request, so a header timeout longer than the request timeout would never apply; and a
	// request that took the whole read time must still have time left to be answered.
	if c.ReadHeaderTimeout > c.ReadTimeout {
		return fmt.Errorf("invalid configuration: http_server.read_header_timeout (%s) must not exceed read_timeout (%s)", c.ReadHeaderTimeout, c.ReadTimeout)
	}
	if c.ReadTimeout > c.WriteTimeout {
		return fmt.Errorf("invalid configuration: http_server.read_timeout (%s) must not exceed write_timeout (%s)", c.ReadTimeout, c.WriteTimeout)
	}
	if _, err := c.ProxyNetworks(); err != nil {
		return err
	}
	if c.HSTSMaxAge < 0 {
		return fmt.Errorf("invalid configuration: http_server.hsts_max_age (%s) must not be negative; zero switches the header off", c.HSTSMaxAge)
	}
	return c.validateBodyLimits()
}
