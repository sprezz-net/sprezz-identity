package http

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// forwardedForHeader is the header a reverse proxy adds to tell who it received the request from. Every proxy on the way
// appends the address it saw, so the left-most entries are written by the client and cannot be believed.
const forwardedForHeader = "X-Forwarded-For"

// clientAddress is the address of whoever sent the request, for counting how often they did something.
//
// It is the address of the connection, unless the connection comes from a trusted proxy. Then the request was passed on
// and the address of the real sender is in X-Forwarded-For: the entries are read from the right, skipping the proxies we
// trust, and the first one that is not trusted is the sender. Reading from the left would let a client write its own
// address into the header and be counted as somebody else, which makes limiting worthless. A header that is not
// readable, or names only trusted proxies, falls back to the address of the connection.
//
// The returned value is a normalised address (IPv4-mapped IPv6 written as IPv4), or the raw RemoteAddr when it is not an
// address at all, so that something is always counted.
func clientAddress(r *http.Request, trusted []netip.Prefix) string {
	peer, ok := parseHostAddr(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !isTrusted(peer, trusted) {
		return peer.String()
	}

	entries := strings.Split(strings.Join(r.Header.Values(forwardedForHeader), ","), ",")
	for i := len(entries) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil {
			return peer.String() // a header that cannot be read is not believed at all
		}
		addr = addr.Unmap()
		if !isTrusted(addr, trusted) {
			return addr.String()
		}
	}
	return peer.String()
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// parseHostAddr reads the address out of "host:port" or of a bare address, without a zone.
func parseHostAddr(hostPort string) (netip.Addr, bool) {
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}
