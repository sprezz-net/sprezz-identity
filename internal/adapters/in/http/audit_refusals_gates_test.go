package http

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// postFrom is a form post to the sign-in page as a browser would send it, with the headers it says where it came from by.
func (f *hostFixture) postFrom(headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, port.RouteWebLogin, strings.NewReader("username=a&password=b"))
	req.Host = "id.example.com"
	req.RemoteAddr = "203.0.113.7:4000"
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.adapter.Router().ServeHTTP(rec, req)
	return rec
}

func TestAuditRefusals_ACrossSitePostIsPublishedWithTheSiteThatSentItAndTheTenantOfTheRequest(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	rec := f.postFrom(map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example.net/attack?token=SECRET"})

	require.Equal(t, http.StatusForbidden, rec.Code)
	got := sink.ofType(model.CrossSiteRequestRefusedEvent)
	require.Len(t, got, 1)
	e := got[0]
	assert.Equal(t, f.known["id.example.com"].ID, e.TenantID, "the tenant of the request, not the administrative one")
	assert.Equal(t, "sec_fetch_site_cross_site", e.Reason)
	assert.Equal(t, "cross-site", e.Details["sec_fetch_site"])
	assert.Equal(t, "evil.example.net", e.Details["origin_host"])
	assert.Equal(t, port.RouteWebLogin, e.Details["path"])
	assert.Equal(t, http.MethodPost, e.Details["method"])
	assert.Equal(t, model.AuditSeverityWarning, e.Severity)
	for k, v := range e.Details {
		assert.NotContains(t, v, "SECRET", "the path and query of the Origin are not kept: %s", k)
	}
}

func TestAuditRefusals_APostThatSaysNothingAboutWhereItCameFromHasItsOwnReason(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	f.postFrom(nil)

	got := sink.ofType(model.CrossSiteRequestRefusedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "no_fetch_metadata", got[0].Reason)
	assert.NotContains(t, got[0].Details, "origin_host")
}

func TestAuditRefusals_AnOriginThatIsNotOursIsNamedAsSuch(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	f.postFrom(map[string]string{"Origin": "https://evil.example.net"})

	got := sink.ofType(model.CrossSiteRequestRefusedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "origin_mismatch", got[0].Reason)
}

// A value that is not one of the four that Fetch Metadata defines is made up by the sender, and is not recorded as sent.
func TestAuditRefusals_AMadeUpFetchSiteIsNotRecordedAsSent(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	f.postFrom(map[string]string{"Sec-Fetch-Site": "<script>alert(1)</script>"})

	got := sink.ofType(model.CrossSiteRequestRefusedEvent)
	require.Len(t, got, 1)
	assert.Empty(t, got[0].Details["sec_fetch_site"])
	assert.NotContains(t, got[0].Reason, "script")
}

// The side of the false positive: a post from a page of this site is the normal case, and it says nothing. The handler
// behind the guard is a stand-in, so the test asks only whether the guard let the request through and stayed silent.
func TestAuditRefusals_APostFromThisSitePublishesNothing(t *testing.T) {
	f, sink, _ := auditedHosts(t)
	reached := false
	guarded := withRefusalGateOf(f.adapter, rejectCrossSite(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	})))
	req := httptest.NewRequest(http.MethodPost, port.RouteWebLogin, nil)
	req.Host = "id.example.com"
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	guarded.ServeHTTP(httptest.NewRecorder(), req)

	assert.True(t, reached)
	assert.Empty(t, sink.ofType(model.CrossSiteRequestRefusedEvent))
}

// withRefusalGateOf puts the request through the same middleware that carries the gate, ahead of the handler.
func withRefusalGateOf(h *HttpAdapter, next http.Handler) http.Handler {
	return h.requestSource(next)
}

func auditedGate(t *testing.T) (*bodyGate, *sinkOfEvents) {
	t.Helper()
	f, sink, _ := auditedHosts(t)
	g := newBodyGate()
	g.configure(tinyBodyLimits())
	g.countRefusals(f.adapter.rates)
	return g, sink
}

func TestAuditRefusals_AnOversizedBodyIsPublishedInTheAdministrativeTrailWithTheNumbersAndNoBody(t *testing.T) {
	g, sink := auditedGate(t)
	req := postFormTo(port.RouteToken, "client_secret=HUNTER2&"+strings.Repeat("x", 1000))
	req.RemoteAddr = "203.0.113.7:4000"

	rec := serveThroughGate(g.middleware(&bodyReader{}), req)

	require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	got := sink.ofType(model.OversizedRequestRefusedEvent)
	require.Len(t, got, 1)
	e := got[0]
	assert.Equal(t, refusalAdmin.ID, e.TenantID, "the gate runs before the tenant is known")
	assert.Equal(t, "too_large", e.Reason)
	assert.Equal(t, port.RouteToken, e.Details["path"])
	assert.Equal(t, "200", e.Details["limit"])
	assert.Equal(t, "413", e.Details["status"])
	assert.NotEmpty(t, e.Details["declared_length"])
	for k, v := range e.Details {
		assert.NotContains(t, v, "HUNTER2", "the body is never recorded: %s", k)
	}
}

func TestAuditRefusals_AMultipartBodyIsPublishedWithItsOwnReason(t *testing.T) {
	g, sink := auditedGate(t)
	req := httptest.NewRequest(http.MethodPost, port.RouteWebLogin, strings.NewReader("--x"))
	req.Header.Set(model.HeaderContentType, "multipart/form-data; boundary=x")

	serveThroughGate(g.middleware(&bodyReader{}), req)

	got := sink.ofType(model.OversizedRequestRefusedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "unsupported_media_type", got[0].Reason)
	assert.Equal(t, "415", got[0].Details["status"])
}

func TestAuditRefusals_ARequestWithinTheLimitPublishesNothing(t *testing.T) {
	g, sink := auditedGate(t)

	serveThroughGate(g.middleware(&bodyReader{}), postFormTo(port.RouteToken, "a=b"))

	assert.Empty(t, sink.events)
}

func TestAuditRefusals_AGateThatHasNoSinkOnlyRefuses(t *testing.T) {
	g := newBodyGate()
	g.configure(tinyBodyLimits())

	rec := serveThroughGate(g.middleware(&bodyReader{}), postFormTo(port.RouteToken, strings.Repeat("x", 1000)))

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
}
