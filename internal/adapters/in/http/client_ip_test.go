package http

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// Client address: believe the forwarding header only from a proxy we trust
// =============================================================================

func prefixes(t *testing.T, cidrs ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func requestFrom(remote string, forwarded ...string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = remote
	for _, f := range forwarded {
		req.Header.Add("X-Forwarded-For", f)
	}
	return req
}

func TestClientAddress(t *testing.T) {
	proxies := []string{"10.0.0.0/8", "192.168.0.0/16", "fd00::/8"}
	tests := []struct {
		name      string
		remote    string
		forwarded []string
		trusted   []string
		want      string
	}{
		{"no proxies configured: the connection", "203.0.113.7:51000", nil, nil, "203.0.113.7"},
		{"no proxies configured: the header is ignored", "203.0.113.7:51000", []string{"198.51.100.1"}, nil, "203.0.113.7"},
		{"untrusted peer cannot set the header", "203.0.113.7:51000", []string{"198.51.100.1"}, proxies, "203.0.113.7"},
		{"trusted proxy, one hop", "10.0.0.5:443", []string{"198.51.100.1"}, proxies, "198.51.100.1"},
		{"trusted proxy, no header", "10.0.0.5:443", nil, proxies, "10.0.0.5"},
		{"two trusted proxies in a row", "10.0.0.5:443", []string{"198.51.100.1, 192.168.1.1"}, proxies, "198.51.100.1"},
		{"read from the right: a client-written entry is not believed", "10.0.0.5:443", []string{"6.6.6.6, 198.51.100.1"}, proxies, "198.51.100.1"},
		{"a client spoofing a trusted address is passed over", "10.0.0.5:443", []string{"10.9.9.9, 198.51.100.1"}, proxies, "198.51.100.1"},
		{"several header lines are one list", "10.0.0.5:443", []string{"6.6.6.6", "198.51.100.1"}, proxies, "198.51.100.1"},
		{"only trusted entries: the connection", "10.0.0.5:443", []string{"192.168.1.1, 10.1.1.1"}, proxies, "10.0.0.5"},
		{"an unreadable entry is not believed", "10.0.0.5:443", []string{"198.51.100.1, garbage"}, proxies, "10.0.0.5"},
		{"an empty header", "10.0.0.5:443", []string{""}, proxies, "10.0.0.5"},
		{"ipv6 sender behind a proxy", "10.0.0.5:443", []string{"2001:db8::7"}, proxies, "2001:db8::7"},
		{"ipv6 proxy", "[fd00::1]:443", []string{"198.51.100.1"}, proxies, "198.51.100.1"},
		{"ipv6 connection", "[2001:db8::9]:51000", nil, nil, "2001:db8::9"},
		{"ipv4-mapped ipv6 is the ipv4 address", "[::ffff:203.0.113.7]:51000", nil, nil, "203.0.113.7"},
		{"ipv4-mapped proxy is trusted as ipv4", "[::ffff:10.0.0.5]:443", []string{"198.51.100.1"}, proxies, "198.51.100.1"},
		{"spaces around entries", "10.0.0.5:443", []string{"  198.51.100.1  "}, proxies, "198.51.100.1"},
		{"remote that is not an address is counted as written", "pipe", nil, nil, "pipe"},
		{"remote without a port", "203.0.113.7", nil, nil, "203.0.113.7"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := requestFrom(tc.remote, tc.forwarded...)

			assert.Equal(t, tc.want, clientAddress(req, prefixes(t, tc.trusted...)))
		})
	}
}
