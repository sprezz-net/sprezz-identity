package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The server never speaks TLS: a reverse proxy does, and says which scheme the browser used. These tests drive the real
// router with a proxy at 10.0.0.5 that is trusted, and a client that is not.

const (
	trustedProxy  = "10.0.0.5:4000"
	untrustedPeer = "203.0.113.7:4000"
	transportHost = "id.example.com"
	transportHSTS = "max-age=31536000"
)

func newTransportAdapter(t *testing.T, appEnv string) *HttpAdapter {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, suc, _, _ := setupTestEnv(ctrl)
	adapter.appEnv = appEnv
	tuc.ResolveTenantContextMock.Optional().Set(func(_ context.Context, host string) (*model.Tenant, error) {
		if host != transportHost {
			return nil, port.ErrTenantNotFound
		}
		return &model.Tenant{ID: uuid.New(), Domain: transportHost, IsActive: true}, nil
	})
	auth.ProcessDiscoveryMetadataMock.Optional().Return(&port.DiscoveryResponse{}, nil)
	suc.ResolveSessionMock.Optional().Return(nil, port.ErrSessionNotFound)
	suc.BuildSessionCookieMock.Optional().Return(&port.CookieIntentResponse{CookieName: "spz_session_default"}, nil)
	return adapter.WithTrustedProxies([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}).WithTransportSecurity(transportHSTS)
}

func requestVia(a *HttpAdapter, method, target, remote, proto string, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.Host, req.RemoteAddr = transportHost, remote
	if proto != "" {
		req.Header.Set("X-Forwarded-Proto", proto)
	}
	rec := httptest.NewRecorder()
	a.Router().ServeHTTP(rec, req)
	return rec
}

func TestSecureTransport_AReadOverPlainHTTPIsRedirectedToHTTPS(t *testing.T) {
	a := newTransportAdapter(t, "production")

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rec := requestVia(a, method, discoveryPath+"?x=1&y=%26", trustedProxy, "http", nil)

		assert.Equal(t, http.StatusPermanentRedirect, rec.Code, method)
		assert.Equal(t, "https://id.example.com"+discoveryPath+"?x=1&y=%26", rec.Header().Get("Location"), "path and query are kept")
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}
}

// The target is built from the tenant that was found. The host the request names may be spelled differently from the
// stored domain (case, the dot of an absolute name), and the redirect still goes to the domain of the tenant: it is not
// built from what the client wrote.
func TestSecureTransport_TheRedirectIsBuiltFromTheTenantAndNotFromTheHostHeader(t *testing.T) {
	a := newTransportAdapter(t, "production")

	for _, host := range []string{"ID.Example.COM", "id.example.com."} {
		req := httptest.NewRequest(http.MethodGet, discoveryPath, nil)
		req.Host, req.RemoteAddr = host, trustedProxy
		req.Header.Set("X-Forwarded-Proto", "http")
		rec := httptest.NewRecorder()

		a.Router().ServeHTTP(rec, req)

		require.Equal(t, http.StatusPermanentRedirect, rec.Code, host)
		assert.Equal(t, "https://"+transportHost+discoveryPath, rec.Header().Get("Location"), host+": the stored domain, not the spelling the client used")
	}
}

// A path that looks like a host does not become one: the target keeps the host of the tenant.
func TestSecureTransport_APathThatLooksLikeAHostStaysAPath(t *testing.T) {
	a := newTransportAdapter(t, "production")

	for _, target := range []string{"//evil.example/x", "/\\evil.example"} {
		rec := requestVia(a, http.MethodGet, target, trustedProxy, "http", nil)

		if rec.Code != http.StatusPermanentRedirect {
			continue // not redirected at all is as good
		}
		loc, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err, target)
		assert.Equal(t, "https", loc.Scheme, target)
		assert.Equal(t, transportHost, loc.Host, target)
	}
}

// Something that is not a read is not repeated over https: what it carried has already crossed the network in the clear.
func TestSecureTransport_ANonReadOverPlainHTTPIsRefused(t *testing.T) {
	a := newTransportAdapter(t, "production")
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/login"}, {http.MethodPost, port.RouteToken}, {http.MethodDelete, "/profile/identities/" + uuid.NewString()},
	} {
		rec := requestVia(a, route.method, route.path, trustedProxy, "http", url.Values{"x": {"y"}})

		assert.Equal(t, http.StatusForbidden, rec.Code, route.method+" "+route.path)
		assert.Empty(t, rec.Header().Get("Location"), "it is not redirected")
		assert.Contains(t, rec.Body.String(), "https")
	}
}

func TestSecureTransport_AnEndpointIsRefusedInJSONAndAPageAsAPage(t *testing.T) {
	a := newTransportAdapter(t, "production")

	api := requestVia(a, http.MethodPost, port.RouteToken, trustedProxy, "http", url.Values{"x": {"y"}})
	page := requestVia(a, http.MethodPost, "/login", trustedProxy, "http", url.Values{"x": {"y"}})

	assert.Equal(t, model.ContentTypeJSON, api.Header().Get(model.HeaderContentType))
	assert.Equal(t, model.ContentTypeHTML, page.Header().Get(model.HeaderContentType))
}

func TestSecureTransport_HTTPSPassesUntouched(t *testing.T) {
	a := newTransportAdapter(t, "production")

	rec := requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "https", nil)

	assert.Equal(t, http.StatusOK, rec.Code)
}

// Several proxies in a row each add an entry, and the last is the one of the proxy that talks to this server.
func TestSecureTransport_OnlyTheLastEntryOfTheHeaderIsRead(t *testing.T) {
	a := newTransportAdapter(t, "production")

	assert.Equal(t, http.StatusOK, requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "http, https", nil).Code,
		"the proxy next to us says https, whatever it was told before")
	assert.Equal(t, http.StatusPermanentRedirect, requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "https, http", nil).Code,
		"the proxy next to us says http")
	assert.Equal(t, http.StatusPermanentRedirect, requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "HTTP", nil).Code, "the scheme is not case sensitive")
}

// What anybody can write is not believed: not from a connection that is no trusted proxy, not when no proxy is trusted.
func TestSecureTransport_AHeaderFromAnUntrustedConnectionChangesNothing(t *testing.T) {
	a := newTransportAdapter(t, "production")

	rec := requestVia(a, http.MethodGet, discoveryPath, untrustedPeer, "http", nil)

	assert.Equal(t, http.StatusOK, rec.Code, "an untrusted client saying http gets no redirect and no refusal")
	assert.Empty(t, rec.Header().Get("Location"))
}

func TestSecureTransport_WithoutATrustedProxyTheHeaderIsIgnored(t *testing.T) {
	a := newTransportAdapter(t, "production").WithTrustedProxies(nil)

	rec := requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "http", nil)

	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestSecureTransport_AMissingHeaderChangesNothing(t *testing.T) {
	a := newTransportAdapter(t, "production")

	assert.Equal(t, http.StatusOK, requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "", nil).Code)
}

// Local development has no TLS at all: the header is not looked at.
func TestSecureTransport_LocalProfileNeverRedirects(t *testing.T) {
	a := newTransportAdapter(t, "local")

	rec := requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "http", nil)

	assert.Equal(t, http.StatusOK, rec.Code)
}

// The redirect is for a host that is a tenant. A host that is not gets the one answer for that, and no redirect that would
// say "this is a real name" only to let it be refused after.
func TestSecureTransport_AnUnknownHostIsNeverRedirected(t *testing.T) {
	a := newTransportAdapter(t, "production")
	req := httptest.NewRequest(http.MethodGet, discoveryPath, nil)
	req.Host, req.RemoteAddr = "nobody.example.org", trustedProxy
	req.Header.Set("X-Forwarded-Proto", "http")
	rec := httptest.NewRecorder()

	a.Router().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Empty(t, rec.Header().Get("Location"))
}

// ---------------------------------------------------------------------------
// Strict-Transport-Security
// ---------------------------------------------------------------------------

func TestStrictTransport_IsSentOutsideTheLocalProfile(t *testing.T) {
	a := newTransportAdapter(t, "production")

	rec := requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "https", nil)

	assert.Equal(t, transportHSTS, rec.Header().Get("Strict-Transport-Security"))
}

func TestStrictTransport_IsNotSentLocally(t *testing.T) {
	a := newTransportAdapter(t, "local")

	rec := requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "", nil)

	assert.Empty(t, rec.Header().Get("Strict-Transport-Security"), "a browser that took the rule for localhost would refuse plain http there")
}

func TestStrictTransport_CanBeSwitchedOff(t *testing.T) {
	a := newTransportAdapter(t, "production").WithTransportSecurity("")

	rec := requestVia(a, http.MethodGet, discoveryPath, trustedProxy, "https", nil)

	assert.Empty(t, rec.Header().Get("Strict-Transport-Security"))
}

// The header is on every answer, a refusal included: a browser that sees only a 404 of this server still learns the rule.
func TestStrictTransport_IsOnRefusalsToo(t *testing.T) {
	a := newTransportAdapter(t, "production")
	req := httptest.NewRequest(http.MethodGet, discoveryPath, nil)
	req.Host, req.RemoteAddr = "nobody.example.org", untrustedPeer
	rec := httptest.NewRecorder()

	a.Router().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, transportHSTS, rec.Header().Get("Strict-Transport-Security"))
}
