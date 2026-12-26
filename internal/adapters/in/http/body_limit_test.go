package http

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Body gate: what is read, what is refused, and what is said about it
// =============================================================================

// tinyBodyLimits are small enough to reach in a test and different per class, so a route in the wrong class shows.
func tinyBodyLimits() port.BodyLimits {
	return port.BodyLimits{Default: 100, OAuth: 200, Registration: 300, Form: 50, Admin: 400, MaxFormFields: 5}
}

// bodyReader is a handler that reads the whole body the way a form handler does, and records what happened.
type bodyReader struct {
	reached int
	read    int
	err     error
}

func (h *bodyReader) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.reached++
	b, err := io.ReadAll(r.Body)
	h.read, h.err = len(b), err
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func bodyGateFor(l port.BodyLimits, next http.Handler) http.Handler {
	g := newBodyGate()
	g.configure(l)
	return g.middleware(next)
}

func postFormTo(path string, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	return req
}

func serveThroughGate(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// A body at the limit is read, and one a byte over is refused, for every class, each with its own limit.
func TestBodyGate_EachClassHasItsOwnLimitAndTheLimitItselfPasses(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		limit int
	}{
		{"oauth", port.RouteToken, 200},
		{"registration", port.RouteRegister, 300},
		{"form", port.RouteWebLogin, 50},
		{"admin", port.RouteAdmin + port.RouteAdminApplications, 400},
		{"default", port.RouteUserInfo, 100},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			at := &bodyReader{}
			over := &bodyReader{}

			atRec := serveThroughGate(bodyGateFor(tinyBodyLimits(), at), postFormTo(tc.path, "a="+strings.Repeat("x", tc.limit-2)))
			overRec := serveThroughGate(bodyGateFor(tinyBodyLimits(), over), postFormTo(tc.path, "a="+strings.Repeat("x", tc.limit-1)))

			assert.Equal(t, http.StatusOK, atRec.Code, "a body exactly at the limit is read")
			assert.Equal(t, tc.limit, at.read)
			assert.Equal(t, http.StatusRequestEntityTooLarge, overRec.Code, "one byte over is refused")
			assert.Zero(t, over.reached, "and the handler never ran: the declared length said so before a byte was read")
		})
	}
}

// A body whose length is not declared (chunked) cannot be refused up front: it is cut off when it reaches the limit, and
// the reader that asked for it sees the error.
func TestBodyGate_ABodyWithNoDeclaredLengthIsCutOffAtTheLimit(t *testing.T) {
	handler := &bodyReader{}
	req := postFormTo(port.RouteToken, "a="+strings.Repeat("x", 5000))
	req.ContentLength = -1 // chunked: unknown

	serveThroughGate(bodyGateFor(tinyBodyLimits(), handler), req)

	require.Equal(t, 1, handler.reached, "it cannot be refused before it is read")
	require.Error(t, handler.err)
	assert.True(t, isBodyTooLarge(handler.err), "the error is the cap, which handlers turn into a 413")
	assert.LessOrEqual(t, handler.read, 200, "no more than the limit was handed to the handler")
}

// A client that lies about its length gets no more than it said, and cannot hand over more than the limit either.
func TestBodyGate_ADeclaredLengthIsNotTrustedToBeTheRealLength(t *testing.T) {
	handler := &bodyReader{}
	req := postFormTo(port.RouteToken, "a="+strings.Repeat("x", 5000))
	req.ContentLength = 10 // says ten, sends five thousand

	serveThroughGate(bodyGateFor(tinyBodyLimits(), handler), req)

	assert.LessOrEqual(t, handler.read, 200)
}

// The refusal is in the shape of the endpoint: JSON for the API, a page for a person, and never the limit or the field.
func TestBodyGate_TheRefusalIsJSONForTheAPIAndAPageForABrowser(t *testing.T) {
	big := "a=" + strings.Repeat("x", 1000)
	tests := []struct {
		name     string
		path     string
		wantJSON bool
	}{
		{"token", port.RouteToken, true},
		{"par", port.RoutePAR, true},
		{"registration", port.RouteRegister, true},
		{"login", port.RouteWebLogin, false},
		{"admin", port.RouteAdmin + port.RouteAdminApplications, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveThroughGate(bodyGateFor(tinyBodyLimits(), &bodyReader{}), postFormTo(tc.path, big))

			assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
			assert.Equal(t, "close", rec.Header().Get("Connection"), "the rest of the body is not read, so the connection is not reused")
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			if tc.wantJSON {
				assert.Contains(t, rec.Header().Get(model.HeaderContentType), "application/json")
				assert.Contains(t, rec.Body.String(), `"error":"invalid_request"`)
			} else {
				assert.Contains(t, rec.Header().Get(model.HeaderContentType), "text/html")
			}
			assert.Contains(t, rec.Body.String(), messageBodyTooLarge)
			assert.NotContains(t, rec.Body.String(), "1000", "no number from the request or the limit is echoed")
		})
	}
}

// Requests with no body are not touched: a page view, a discovery document, a redirect.
func TestBodyGate_ARequestWithoutABodyPassesUntouched(t *testing.T) {
	handler := &bodyReader{}

	rec := serveThroughGate(bodyGateFor(tinyBodyLimits(), handler), httptest.NewRequest(http.MethodGet, port.RouteWebLogin, nil))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 1, handler.reached)
	assert.Zero(t, handler.read)
}

// =============================================================================
// Multipart and the number of fields
// =============================================================================

// No handler parses multipart/form-data, and ParseMultipartForm would hold 32 MiB in memory by default, so it is refused
// whatever its size, on every route.
func TestBodyGate_MultipartIsRefusedOnEveryRoute(t *testing.T) {
	for _, path := range []string{port.RouteToken, port.RouteRegister, port.RouteWebLogin, port.RouteAdmin + port.RouteAdminUsers, "/anything"} {
		for _, contentType := range []string{"multipart/form-data; boundary=x", "Multipart/Form-Data; boundary=x", "multipart/mixed; boundary=x"} {
			t.Run(path+" "+contentType, func(t *testing.T) {
				handler := &bodyReader{}
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("--x\r\n\r\n--x--"))
				req.Header.Set(model.HeaderContentType, contentType)

				rec := serveThroughGate(bodyGateFor(tinyBodyLimits(), handler), req)

				assert.Equal(t, http.StatusUnsupportedMediaType, rec.Code)
				assert.Zero(t, handler.reached)
				assert.Equal(t, "close", rec.Header().Get("Connection"))
			})
		}
	}
}

func TestBodyGate_OtherContentTypesAreNotMistakenForMultipart(t *testing.T) {
	for _, contentType := range []string{model.ContentTypeFormUrlEncoded, "application/json", "application/json; charset=utf-8", "text/plain", ""} {
		handler := &bodyReader{}
		req := httptest.NewRequest(http.MethodPost, port.RouteToken, strings.NewReader("a=b"))
		if contentType != "" {
			req.Header.Set(model.HeaderContentType, contentType)
		}

		rec := serveThroughGate(bodyGateFor(tinyBodyLimits(), handler), req)

		assert.Equal(t, http.StatusOK, rec.Code, "content type %q", contentType)
	}
}

func fields(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "k=v"
	}
	return strings.Join(parts, "&")
}

// A form of a few kilobytes can hold thousands of tiny fields, and parsing them costs CPU and memory long before the bytes
// add up. net/http has no limit on their number, so the gate has one.
func TestBodyGate_AFormWithTooManyFieldsIsRefusedWhateverItsSize(t *testing.T) {
	limits := tinyBodyLimits()
	limits.OAuth = 10_000 // room for the bytes: only the number of fields is under test
	limits.MaxFormFields = 5

	atLimit := &bodyReader{}
	over := &bodyReader{}
	atRec := serveThroughGate(bodyGateFor(limits, atLimit), postFormTo(port.RouteToken, fields(5)))
	overRec := serveThroughGate(bodyGateFor(limits, over), postFormTo(port.RouteToken, fields(6)))

	assert.Equal(t, http.StatusOK, atRec.Code, "five fields are allowed")
	assert.Equal(t, http.StatusRequestEntityTooLarge, overRec.Code, "six are not")
	assert.True(t, isBodyTooLarge(over.err), "the handler that reads it sees the cap, and turns it into a 413")
}

func TestBodyGate_TheFieldLimitAppliesToTheQueryStringToo(t *testing.T) {
	limits := tinyBodyLimits()
	limits.MaxFormFields = 5

	ok := serveThroughGate(bodyGateFor(limits, &bodyReader{}), httptest.NewRequest(http.MethodGet, port.RouteAuthorize+"?"+fields(5), nil))
	tooMany := serveThroughGate(bodyGateFor(limits, &bodyReader{}), httptest.NewRequest(http.MethodGet, port.RouteAuthorize+"?"+fields(6), nil))
	none := serveThroughGate(bodyGateFor(limits, &bodyReader{}), httptest.NewRequest(http.MethodGet, port.RouteAuthorize, nil))

	assert.Equal(t, http.StatusOK, ok.Code)
	assert.Equal(t, http.StatusRequestEntityTooLarge, tooMany.Code)
	assert.Equal(t, http.StatusOK, none.Code, "no query string is not one field too many")
}

// The "&" of a JSON string or a URL inside a document is not a field separator: a registration with a long redirect URI
// with a query string must not be refused as a form with too many fields.
func TestBodyGate_AJSONBodyIsNotCountedForFields(t *testing.T) {
	limits := tinyBodyLimits()
	limits.MaxFormFields = 2
	handler := &bodyReader{}
	body := `{"redirect_uris":["https://a.example.com/cb?x=1&y=2&z=3&w=4&v=5&u=6"]}`
	req := httptest.NewRequest(http.MethodPost, port.RouteRegister, strings.NewReader(body))
	req.Header.Set(model.HeaderContentType, model.ContentTypeJSON)

	rec := serveThroughGate(bodyGateFor(limits, handler), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, len(body), handler.read)
}

// A value may contain an encoded ampersand (%26): it is one field, not two.
func TestBodyGate_AnEncodedAmpersandIsNotASeparator(t *testing.T) {
	limits := tinyBodyLimits()
	limits.OAuth = 10_000
	limits.MaxFormFields = 2
	handler := &bodyReader{}

	rec := serveThroughGate(bodyGateFor(limits, handler), postFormTo(port.RouteToken, "a="+strings.Repeat("x%26y", 100)+"&b=1"))

	assert.Equal(t, http.StatusOK, rec.Code)
}

// The count is kept across reads: a form that arrives in pieces is counted as a whole.
func TestBodyGate_TheFieldCountSurvivesAFormThatArrivesInPieces(t *testing.T) {
	limits := tinyBodyLimits()
	limits.OAuth = 10_000
	limits.MaxFormFields = 5
	pieces := io.MultiReader(strings.NewReader(fields(3)+"&"), strings.NewReader(fields(3)))
	req := httptest.NewRequest(http.MethodPost, port.RouteToken, pieces)
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.ContentLength = -1
	handler := &bodyReader{}

	serveThroughGate(bodyGateFor(limits, handler), req)

	assert.True(t, isBodyTooLarge(handler.err), "six fields in two pieces are six fields")
}

// =============================================================================
// Through the real router: the gate is wired in, first, and the handlers answer what it leaves them
// =============================================================================

// oversized is a form body well over every default limit.
func oversized() string { return "a=" + strings.Repeat("x", 300<<10) }

func TestBodyGate_TheRouterCapsTheOAuthEndpointsBeforeClientAuthentication(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, storage, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl) // strict mocks: client lookup and every use case are off limits
	tuc.ResolveTenantContextMock.Optional().Return(&model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil)
	_ = storage

	for _, path := range []string{port.RouteToken, port.RoutePAR, port.RouteIntrospect, port.RouteRevoke} {
		req := postFormTo(path, oversized())
		req.Host = "test.com"
		rec := serveThroughGate(adapter.Router(), req)

		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code, path)
		assert.Contains(t, rec.Body.String(), `"error":"invalid_request"`, path)
		assert.NotContains(t, rec.Body.String(), "invalid_client", "%s: the body was refused before anyone looked at the client", path)
	}
}

// Without a declared length the body is read until the cap, and the endpoint answers 413 and not "no client_id".
func TestBodyGate_AChunkedBodyAtTheTokenEndpointIsAnsweredWith413(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tuc.ResolveTenantContextMock.Optional().Return(&model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil)
	req := postFormTo(port.RouteToken, oversized())
	req.Host = "test.com"
	req.ContentLength = -1

	rec := serveThroughGate(adapter.Router(), req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	assert.NotContains(t, rec.Body.String(), "missing client identifier")
}

func TestBodyGate_ARegistrationDocumentOverTheLimitIsRefusedAndOneUnderItIsNotReadAsTooLarge(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, auth, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tuc.ResolveTenantContextMock.Optional().Return(&model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil)
	auth.ProcessDynamicRegistrationMock.Optional().Return(nil, errors.New("refused for another reason"))
	register := func(body string, declared bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, port.RouteRegister, strings.NewReader(body))
		req.Header.Set(model.HeaderContentType, model.ContentTypeJSON)
		req.Host = "test.com"
		if !declared {
			req.ContentLength = -1
		}
		return serveThroughGate(adapter.Router(), req)
	}
	huge := `{"client_name":"` + strings.Repeat("a", 200<<10) + `"}`

	assert.Equal(t, http.StatusRequestEntityTooLarge, register(huge, true).Code, "declared: refused up front")
	cut := register(huge, false)
	assert.Equal(t, http.StatusRequestEntityTooLarge, cut.Code, "not declared: cut off while the decoder reads it")
	assert.Contains(t, cut.Body.String(), "invalid_request")
	assert.Equal(t, http.StatusBadRequest, register(`{"client_name":"ok"}`, true).Code, "a normal document reaches the use case")
}

func TestBodyGate_ThePublicFormsAreCappedMuchLowerThanTheAdminConsole(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tuc.ResolveTenantContextMock.Optional().Return(&model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil)
	body := "a=" + strings.Repeat("x", 20<<10) // 20 KiB: over the 16 KiB of a public form

	login := postFormTo(port.RouteWebLogin, body)
	login.Host = "test.com"

	assert.Equal(t, http.StatusRequestEntityTooLarge, serveThroughGate(adapter.Router(), login).Code)
}

// The admin console takes larger forms (lists of URIs, scopes, audiences), but not unbounded ones.
func TestBodyGate_TheAdminConsoleTakesAFormOfLegitimateSizeAndRefusesAHugeOne(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.PatchProfileMock.Optional().Return(nil)
	p := testProfile()
	f.stubProfilePage(p, nil)
	path := "/admin/applications/profiles/" + p.ID.String() + "/authentication"
	form := func(extra string) url.Values {
		return url.Values{"token_endpoint_auth_method": {"client_secret_post"}, "signing_algorithm": {"RS256"}, "grant_types": {"authorization_code"}, "pad": {extra}}
	}

	roomy := f.do(http.MethodPut, path, form(strings.Repeat("x", 100<<10)), htmx())
	huge := f.do(http.MethodPut, path, form(strings.Repeat("x", 400<<10)), htmx())

	assert.NotEqual(t, http.StatusRequestEntityTooLarge, roomy.Code, "100 KiB is within the 256 KiB of the console")
	assert.Equal(t, http.StatusRequestEntityTooLarge, huge.Code)
}

// The typed delete confirmation is read by hand from a DELETE body. It had a cap of its own that was blind to the
// connection; the gate caps it now, before the handler runs, and it still works at a normal size.
func TestBodyGate_TheDeleteConfirmationIsStillReadAndIsCappedByTheGate(t *testing.T) {
	f := newPagesFixture(t)
	tenantPath := "/admin/tenants/" + uuid.NewString()
	f.tenants.DeleteTenantMock.Optional().Return(nil)

	huge := f.do(http.MethodDelete, tenantPath, url.Values{"confirmation": {strings.Repeat("x", 400<<10)}}, htmx())

	assert.Equal(t, http.StatusRequestEntityTooLarge, huge.Code)
}

// =============================================================================
// On a real server: an actual upload, and what happens to the connection
// =============================================================================

func startBodyServer(t *testing.T, limits port.BodyLimits, handler http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(bodyGateFor(limits, handler))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A 10 MiB upload, which is what Go's own form limit would have accepted, is refused with a 413 and its body is not read:
// the request is answered before the upload finishes.
func TestBodyGate_ATenMegabyteUploadIsRefusedWithoutBeingRead(t *testing.T) {
	var reached atomic.Bool
	base := startBodyServer(t, tinyBodyLimits(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	var sent atomic.Int64 // what the client's transport managed to write before the answer came back
	upload := &countingReader{r: strings.NewReader("a=" + strings.Repeat("x", 10<<20)), n: &sent}

	req, err := http.NewRequest(http.MethodPost, base+port.RouteToken, upload)
	require.NoError(t, err)
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.ContentLength = 2 + 10<<20 // a client that says how much it is about to send, as a browser or curl does

	resp, err := http.DefaultClient.Do(req)

	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	assert.False(t, reached.Load())
	assert.True(t, resp.Close || resp.Header.Get("Connection") == "close", "the server closes the connection instead of reading on")
	assert.Less(t, sent.Load(), int64(10<<20), "the client was not made to send all of it first")
}

// countingReader counts what is read from it, safely across the goroutines of the HTTP client.
type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// A body that streams with no declared length and never ends is cut off at the limit: the server does not read it for ever.
func TestBodyGate_AnEndlessChunkedUploadIsCutOff(t *testing.T) {
	var handled atomic.Int64
	base := startBodyServer(t, tinyBodyLimits(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		handled.Store(n)
		if isBodyTooLarge(err) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}))
	endless := io.MultiReader(strings.NewReader("a="), &repeatReader{b: 'x'})
	req, err := http.NewRequest(http.MethodPost, base+port.RouteToken, endless) // a reader of unknown length: chunked
	require.NoError(t, err)
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)

	resp, err := http.DefaultClient.Do(req)

	if err == nil { // the server may also have closed the connection before the client was done writing
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	}
	assert.LessOrEqual(t, handled.Load(), int64(200), "never more than the limit was handed to the handler")
}

// repeatReader is a reader that never ends.
type repeatReader struct{ b byte }

func (r *repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

// A normal request on the same server is untouched, so the limit does not cost a legitimate client anything.
func TestBodyGate_ANormalRequestOnARealServerIsAnswered(t *testing.T) {
	base := startBodyServer(t, tinyBodyLimits(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_, _ = io.WriteString(w, r.Form.Get("a"))
	}))

	resp, err := http.PostForm(base+port.RouteToken, url.Values{"a": {"hello"}})

	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "hello", string(body))
}

// After a body is cut off by the cap, the server must close the connection and not drain what is left of it: draining is
// what lets a client make the server read an oversized upload anyway. Passing the real ResponseWriter to MaxBytesReader is
// what tells net/http so, and the difference shows on the wire: the next request on the same connection fails.
func TestBodyGate_AConnectionThatSentTooMuchIsClosedAndNotDrained(t *testing.T) {
	base := startBodyServer(t, tinyBodyLimits(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body) // reads until the cap
		if isBodyTooLarge(err) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	addr := strings.TrimPrefix(base, "http://")
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	// A chunked body over the limit, then the end of it, then a second request on the same connection.
	chunk := strings.Repeat("x", 4000)
	request := "POST " + port.RouteToken + " HTTP/1.1\r\nHost: x\r\nContent-Type: " + model.ContentTypeFormUrlEncoded +
		"\r\nTransfer-Encoding: chunked\r\n\r\n" + "fa0\r\n" + chunk + "\r\n0\r\n\r\n"
	_, err = io.WriteString(conn, request)
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)

	_, _ = io.WriteString(conn, "GET "+port.RouteUserInfo+" HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = http.ReadResponse(reader, nil)

	assert.Error(t, err, "the connection was closed after the oversized body, so a second request on it gets no answer")
}

// The gate runs before the tenant lookup, which is a database call. An oversized body to any host, known or not, is refused
// without that call being made: a flood of large requests costs no queries.
func TestBodyGate_AnOversizedRequestIsRefusedBeforeTheTenantIsLookedUp(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	lookups := 0
	tuc.ResolveTenantContextMock.Optional().Set(func(context.Context, string) (*model.Tenant, error) {
		lookups++
		return &model.Tenant{ID: uuid.New(), Domain: "test.com", IsActive: true}, nil
	})
	req := postFormTo(port.RouteWebLogin, oversized())
	req.Host = "test.com"

	rec := serveThroughGate(adapter.Router(), req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	assert.Zero(t, lookups, "no tenant lookup was made for a request that was too large")
}

// The same for a request that is fine: it does reach the lookup, so the test above is about the order and not about the
// lookup being unreachable.
func TestBodyGate_ARequestOfNormalSizeDoesReachTheTenantLookup(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	lookups := 0
	tuc.ResolveTenantContextMock.Optional().Set(func(context.Context, string) (*model.Tenant, error) {
		lookups++
		return nil, port.ErrTenantNotFound
	})
	req := postFormTo(port.RouteWebLogin, "a=b")
	req.Host = "test.com"

	serveThroughGate(adapter.Router(), req)

	assert.Equal(t, 1, lookups)
}

// -----------------------------------------------------------------------------
// What the gate refuses is counted against the sender
// -----------------------------------------------------------------------------

// countingGate is a body gate that counts its refusals, with room for two of them.
func countingGate(next http.Handler) http.Handler {
	rates, _ := gateWith(tight())
	g := newBodyGate()
	g.configure(tinyBodyLimits())
	g.countRefusals(rates)
	return g.middleware(next)
}

func oversizedFrom(remote string, path string) *http.Request {
	req := postFormTo(path, "a="+strings.Repeat("x", 500))
	req.RemoteAddr = remote
	return req
}

func TestBodyGate_AClientThatKeepsSendingOversizedBodiesIsLimited(t *testing.T) {
	h := countingGate(&bodyReader{})

	first := serveThroughGate(h, oversizedFrom("203.0.113.7:1000", port.RouteWebLogin))
	second := serveThroughGate(h, oversizedFrom("203.0.113.7:1001", port.RouteWebLogin))
	third := serveThroughGate(h, oversizedFrom("203.0.113.7:1002", port.RouteWebLogin))

	assert.Equal(t, http.StatusRequestEntityTooLarge, first.Code)
	assert.Equal(t, http.StatusRequestEntityTooLarge, second.Code)
	assert.Equal(t, http.StatusTooManyRequests, third.Code, "past the rule the answer is 429, before the request is looked at")
	assert.NotEmpty(t, third.Header().Get("Retry-After"))
}

func TestBodyGate_ApiEndpointsAreRefusedInJSONAndPagesAsPages(t *testing.T) {
	h := countingGate(&bodyReader{})
	for range 2 {
		serveThroughGate(h, oversizedFrom("203.0.113.8:1", port.RouteToken))
	}

	api := serveThroughGate(h, oversizedFrom("203.0.113.8:2", port.RouteToken))
	page := serveThroughGate(h, oversizedFrom("203.0.113.8:3", port.RouteWebLogin))

	assert.Equal(t, http.StatusTooManyRequests, api.Code)
	assert.Equal(t, model.ContentTypeJSON, api.Header().Get(model.HeaderContentType))
	assert.Equal(t, http.StatusTooManyRequests, page.Code)
	assert.Equal(t, model.ContentTypeHTML, page.Header().Get(model.HeaderContentType))
}

// Another address is not held up by it, and a request that is within its limit is never counted.
func TestBodyGate_OnlyTheSenderOfOversizedBodiesPays(t *testing.T) {
	h := countingGate(&bodyReader{})
	for range 3 {
		serveThroughGate(h, oversizedFrom("203.0.113.9:1", port.RouteWebLogin))
	}

	other := serveThroughGate(h, oversizedFrom("198.51.100.1:1", port.RouteWebLogin))
	fine := serveThroughGate(h, func() *http.Request {
		req := postFormTo(port.RouteWebLogin, "a=b")
		req.RemoteAddr = "203.0.113.9:2"
		return req
	}())

	assert.Equal(t, http.StatusRequestEntityTooLarge, other.Code, "another address has its own count")
	assert.Equal(t, http.StatusTooManyRequests, fine.Code, "a sender past the limit is refused whatever it sends: it is the sender that is limited")
}

func TestBodyGate_MultipartAndTooManyFieldsAreCountedToo(t *testing.T) {
	h := countingGate(&bodyReader{})
	multipart := postFormTo(port.RouteWebLogin, "a=b")
	multipart.Header.Set(model.HeaderContentType, "multipart/form-data; boundary=x")
	multipart.RemoteAddr = "203.0.113.10:1"
	manyFields := httptest.NewRequest(http.MethodGet, port.RouteWebLogin+"?"+strings.Repeat("a=b&", 10)+"z=1", nil)
	manyFields.RemoteAddr = "203.0.113.10:2"

	serveThroughGate(h, multipart)
	serveThroughGate(h, manyFields)
	third := serveThroughGate(h, oversizedFrom("203.0.113.10:3", port.RouteWebLogin))

	assert.Equal(t, http.StatusTooManyRequests, third.Code)
}

func TestBodyGate_WithoutARateGateNothingIsCounted(t *testing.T) {
	h := bodyGateFor(tinyBodyLimits(), &bodyReader{})
	for range 10 {
		assert.Equal(t, http.StatusRequestEntityTooLarge, serveThroughGate(h, oversizedFrom("203.0.113.11:1", port.RouteWebLogin)).Code)
	}
}

// The adapter connects the two gates: a client that keeps sending oversized bodies to the real router is limited. The
// body gate runs before the tenant lookup, so nothing about a tenant has to be set up for this.
func TestHttpAdapter_OversizedRequestsAreCountedThroughTheRouter(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, _, _, _, _, _ := setupTestEnv(ctrl)
	limiterClock := portmock.NewMockClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	adapter.WithBodyLimits(tinyBodyLimits()).WithRateLimiter(memory.NewRateLimiter(limiterClock, 0), tight())

	send := func() int {
		return serveThroughGate(adapter.Router(), oversizedFrom("203.0.113.20:1", port.RouteWebLogin)).Code
	}

	assert.Equal(t, http.StatusRequestEntityTooLarge, send())
	assert.Equal(t, http.StatusRequestEntityTooLarge, send())
	assert.Equal(t, http.StatusTooManyRequests, send(), "the third is refused for the sender's history, not for its size")
}
