package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The probes belong to no tenant and sit ahead of every middleware. These tests drive the real router with a tenant lookup
// that fails the test if it is ever asked, so a probe that reaches the host gate is caught.

type probeFixture struct {
	adapter *HttpAdapter
	ready   *portmock.ReadinessCheckerMock
}

func newProbeFixture(t *testing.T) *probeFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tuc.ResolveTenantContextMock.Optional().Set(func(context.Context, string) (*model.Tenant, error) {
		t.Error("a probe must not look up a tenant")
		return nil, port.ErrTenantNotFound
	})
	ready := portmock.NewReadinessCheckerMock(ctrl)
	adapter.WithReadiness(ready)
	return &probeFixture{adapter: adapter, ready: ready}
}

func (f *probeFixture) probe(method, path, host string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	f.adapter.Router().ServeHTTP(rec, req)
	return rec
}

// A probe's Host is an address or a service name: it is not a tenant and must not be asked to be one.
func TestProbes_AreAnsweredForAnyHostAndAskNoTenant(t *testing.T) {
	for _, host := range []string{"10.0.0.7:8080", "sprezz-identity.internal", "localhost", "", "not a host at all", "[::1]:8080"} {
		t.Run(host, func(t *testing.T) {
			f := newProbeFixture(t)
			f.ready.ReadyMock.Return(nil)

			live := f.probe(http.MethodGet, port.RouteHealth, host)
			ready := f.probe(http.MethodGet, port.RouteReady, host)

			assert.Equal(t, http.StatusOK, live.Code)
			assert.Equal(t, http.StatusOK, ready.Code)
		})
	}
}

// Liveness does not ask the database: a database that is down must not make an orchestrator restart a server that would
// be fine again when the database is back.
func TestProbes_LivenessNeverAsksTheDatabase(t *testing.T) {
	f := newProbeFixture(t) // the readiness mock is strict: any call fails the test

	rec := f.probe(http.MethodGet, port.RouteHealth, "10.0.0.7")

	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestProbes_ReadinessAsksTheDatabaseAndFailsWithIt(t *testing.T) {
	f := newProbeFixture(t)
	f.ready.ReadyMock.Return(errors.New("dial tcp 10.0.0.5:5432: connection refused"))

	rec := f.probe(http.MethodGet, port.RouteReady, "10.0.0.7")

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// What is wrong is in the log and not in the answer: a probe is reachable by whoever can reach the port.
func TestProbes_SayNothingAboutTheServer(t *testing.T) {
	f := newProbeFixture(t)
	f.ready.ReadyMock.Return(errors.New("dial tcp 10.0.0.5:5432: connection refused"))

	failing := f.probe(http.MethodGet, port.RouteReady, "10.0.0.7")

	assert.NotContains(t, failing.Body.String(), "10.0.0.5")
	assert.NotContains(t, failing.Body.String(), "5432")
	assert.NotContains(t, failing.Body.String(), "refused")
	assert.Equal(t, "not ready", failing.Body.String())
}

func TestProbes_AreNeverCachedAndCarryNoSession(t *testing.T) {
	f := newProbeFixture(t)
	f.ready.ReadyMock.Return(nil)

	for _, path := range []string{port.RouteHealth, port.RouteReady} {
		rec := f.probe(http.MethodGet, path, "10.0.0.7")

		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"), path)
		assert.Empty(t, rec.Header().Values("Set-Cookie"), path)
	}
}

// Only a read asks a probe. A POST is not a probe, and does not get to ask the database anything.
func TestProbes_OnlyAReadIsAnswered(t *testing.T) {
	f := newProbeFixture(t)
	f.ready.ReadyMock.Optional().Return(nil)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := f.probe(method, port.RouteReady, "10.0.0.7")

		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, method)
		assert.Equal(t, "GET, HEAD", rec.Header().Get("Allow"), method)
	}
	assert.Equal(t, http.StatusOK, f.probe(http.MethodHead, port.RouteHealth, "10.0.0.7").Code)
}

// A server with no checker wired reports itself ready as soon as it serves, which is what liveness always does.
func TestProbes_WithoutACheckerReadyMeansServing(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, _, _, _, _, _ := setupTestEnv(ctrl)
	req := httptest.NewRequest(http.MethodGet, port.RouteReady, nil)
	rec := httptest.NewRecorder()

	adapter.Router().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
}

// A database that never answers cannot hold a probe: the check is given a deadline, and when it runs out the probe says not
// ready. The stand-in waits for the deadline of its context, the way a connection that does not answer does.
func TestProbes_ASlowDatabaseIsNotReadyAndDoesNotHangTheProbe(t *testing.T) {
	f := newProbeFixture(t)
	var given time.Duration
	f.ready.ReadyMock.Set(func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		require.True(t, ok, "the check is given a deadline")
		given = time.Until(deadline)
		<-ctx.Done()
		return ctx.Err()
	})
	start := time.Now()

	rec := f.probe(http.MethodGet, port.RouteReady, "10.0.0.7")

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.LessOrEqual(t, given, readinessTimeout, "it waits no longer than readinessTimeout")
	assert.Greater(t, given, readinessTimeout/2)
	assert.Less(t, time.Since(start), readinessTimeout+time.Second, "and the probe came back soon after it ran out")
}

// The probes do not weaken any gate: another path to the same server still meets the host gate.
func TestProbes_OtherPathsStillMeetTheHostGate(t *testing.T) {
	ctrl := minimock.NewController(t)
	adapter, _, _, _, tuc, _, _, _, _ := setupTestEnv(ctrl)
	tuc.ResolveTenantContextMock.Return(nil, port.ErrTenantNotFound)
	adapter.WithReadiness(portmock.NewReadinessCheckerMock(ctrl))

	for _, path := range []string{"/login", "/healthz/x", "/readyz/", "/HEALTHZ", "/healthz.json"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "10.0.0.7"
		rec := httptest.NewRecorder()

		adapter.Router().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code, path)
	}
}
