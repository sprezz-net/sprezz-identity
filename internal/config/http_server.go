package config

import (
	"fmt"
	"time"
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
	return nil
}
