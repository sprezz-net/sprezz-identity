package http

import (
	"net/http"
	"net/netip"
)

// proxyTrust is the set of reverse proxies in front of the server: the networks whose word about a request is believed.
// A client can write any header, so what a header says (who the client is, which scheme it used) counts only when the
// connection it arrived on comes from one of these. It is shared by pointer between the parts that ask, which are built
// before it is known; until it is set nobody is trusted, so a header is never believed by accident.
type proxyTrust struct {
	networks []netip.Prefix
}

func newProxyTrust() *proxyTrust { return &proxyTrust{} }

// set replaces the trusted networks. Call it before the server takes requests.
func (p *proxyTrust) set(networks []netip.Prefix) { p.networks = networks }

// list is the trusted networks; none when there is no set.
func (p *proxyTrust) list() []netip.Prefix {
	if p == nil {
		return nil
	}
	return p.networks
}

// trusts reports whether the connection of a request comes from a trusted proxy.
func (p *proxyTrust) trusts(r *http.Request) bool {
	peer, ok := parseHostAddr(r.RemoteAddr)
	return ok && isTrusted(peer, p.list())
}

// clientAddress is the address of whoever sent the request, as far as this server can tell (see clientAddress).
func (p *proxyTrust) clientAddress(r *http.Request) string {
	return clientAddress(r, p.list())
}
