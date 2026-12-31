package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
)

func serveWithSource(h *HttpAdapter, remote, forwarded string) port.RequestSource {
	var got port.RequestSource
	handler := h.requestSource(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = port.RequestSourceFrom(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remote
	req.Header.Set("User-Agent", "test-agent")
	req.Header.Set("X-Request-Id", "req-1")
	if forwarded != "" {
		req.Header.Set("X-Forwarded-For", forwarded)
	}
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return got
}

func TestAudit_TheRequestCarriesItsSourceForTheServices(t *testing.T) {
	h := &HttpAdapter{rates: newRateGate(), proxies: newProxyTrust()}
	h.WithAudit(&sinkOfEvents{})

	got := serveWithSource(h, "203.0.113.7:4000", "")

	assert.Equal(t, port.RequestSource{IP: "203.0.113.7", UserAgent: "test-agent", RequestID: "req-1"}, got)
}

func TestAudit_AForwardedAddressIsBelievedOnlyFromATrustedProxy(t *testing.T) {
	h := &HttpAdapter{rates: newRateGate(), proxies: trusting("10.0.0.0/8")}
	h.WithAudit(&sinkOfEvents{})

	assert.Equal(t, "198.51.100.9", serveWithSource(h, "10.1.2.3:80", "198.51.100.9").IP, "behind the proxy that is trusted")
	assert.Equal(t, "192.0.2.50", serveWithSource(h, "192.0.2.50:80", "198.51.100.9").IP, "a client cannot name its own address")
}

func TestAudit_WithoutASinkTheRequestIsLeftAlone(t *testing.T) {
	h := &HttpAdapter{rates: newRateGate(), proxies: newProxyTrust()}

	assert.Equal(t, port.RequestSource{}, serveWithSource(h, "203.0.113.7:4000", ""))
}
