package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/config"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The composition root: what the server reads from its configuration, how it starts, serves and stops, and what it does
// when it cannot start. The whole server runs against the real database, in a schema of its own, on a port the test picks.

// safeBuffer is a log destination that the workers may write to while a test reads it.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *safeBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func captureLog(t *testing.T) *safeBuffer {
	t.Helper()
	out := &safeBuffer{}
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return out
}

func TestServerSettings_TakeEveryTimeoutAndLimitOfTheConfiguration(t *testing.T) {
	c := config.HTTPServerConfig{
		ReadHeaderTimeout: 1 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second,
		IdleTimeout: 4 * time.Second, MaxHeaderBytes: 5, ShutdownTimeout: 6 * time.Second,
	}

	got := serverSettings(c)

	assert.Equal(t, 1*time.Second, got.ReadHeaderTimeout)
	assert.Equal(t, 2*time.Second, got.ReadTimeout)
	assert.Equal(t, 3*time.Second, got.WriteTimeout)
	assert.Equal(t, 4*time.Second, got.IdleTimeout)
	assert.Equal(t, 5, got.MaxHeaderBytes)
	assert.Equal(t, 6*time.Second, got.ShutdownTimeout)
}

func TestConfigureLogging_TheLevelOfTheConfigurationIsTheLevelOfTheLogger(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	ctx := context.Background()

	for level, want := range map[string]struct{ debug, info, warn, errorLevel bool }{
		"debug":   {true, true, true, true},
		"info":    {false, true, true, true},
		"":        {false, true, true, true},
		"unknown": {false, true, true, true},
		"WARN":    {false, false, true, true},
		"error":   {false, false, false, true},
	} {
		configureLogging(&config.Config{LogLevel: level})

		logger := slog.Default()
		assert.Equal(t, want.debug, logger.Enabled(ctx, slog.LevelDebug), "debug at %q", level)
		assert.Equal(t, want.info, logger.Enabled(ctx, slog.LevelInfo), "info at %q", level)
		assert.Equal(t, want.warn, logger.Enabled(ctx, slog.LevelWarn), "warn at %q", level)
		assert.Equal(t, want.errorLevel, logger.Enabled(ctx, slog.LevelError), "error at %q", level)
	}
}

func TestLogRateLimitPolicy_SaysWhetherLimitingIsOnAndForHowManyNodes(t *testing.T) {
	out := captureLog(t)

	logRateLimitPolicy(port.RateLimitPolicy{Enabled: false}, 3)
	assert.Contains(t, out.String(), "Rate limiting is off.")

	out.Reset()
	logRateLimitPolicy(port.RateLimitPolicy{Enabled: true}, 3)
	assert.Contains(t, out.String(), "Rate limiting is on: 3 node(s).")
}

func TestLogProxyTrust_WarnsOnlyWhenNoProxyIsTrustedOutsideTheLocalProfile(t *testing.T) {
	out := captureLog(t)

	logProxyTrust("production", 2)
	assert.Contains(t, out.String(), "2 trusted prox(ies).")
	assert.NotContains(t, out.String(), "No reverse proxy is trusted")

	out.Reset()
	logProxyTrust("production", 0)
	assert.Contains(t, out.String(), "No reverse proxy is trusted", "behind a proxy, every client would be counted as the proxy")

	out.Reset()
	logProxyTrust("local", 0)
	assert.NotContains(t, out.String(), "No reverse proxy is trusted", "a developer's machine has none")
}

// ---- the whole server, against the real database ----

// serverWorld is a configuration that points at a schema of its own and a listener the test owns.
type serverWorld struct {
	cfg      *config.Config
	listener net.Listener
	base     string
	// client is the only way the tests talk to the server. It does not keep connections alive: the shared default client sometimes
	// dials a second connection while it reuses the first, and the server holds that one as new (it never sends a byte) until five
	// seconds have passed, which is as long as the shutdown of these tests waits. One in a few dozen runs stopped late because of it.
	client *http.Client
}

func newServerWorld(t *testing.T) *serverWorld {
	t.Helper()
	db := newRekeyDB(t) // a migrated schema; the server migrates it again, which has nothing left to do
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	cfg := db.config(oldMasterKey, "")
	cfg.Port = "0"
	cfg.IdentityServer.AdminTenantDomain = "admin.example.com"
	cfg.IdentityServer.TokenPruningInterval = time.Hour
	cfg.IdentityServer.KeyMaintenanceInterval = time.Minute
	cfg.IdentityServer.KeyRotationInterval = 24 * time.Hour
	cfg.IdentityServer.KeyRetention = 72 * time.Hour
	cfg.IdentityServer.SessionAbsoluteLifetime = 24 * time.Hour
	cfg.IdentityServer.SessionIdleTimeout = 8 * time.Hour
	cfg.IdentityServer.AdminSessionAbsoluteLifetime = 8 * time.Hour
	cfg.IdentityServer.AdminSessionIdleTimeout = time.Hour
	cfg.IdentityServer.RateLimit.Nodes = 1
	cfg.Audit = config.AuditConfig{RetentionStandard: 400 * 24 * time.Hour, RetentionNoisy: 90 * 24 * time.Hour, MaintainInterval: time.Hour, PartitionsAhead: 3}
	cfg.HTTPServer = config.HTTPServerConfig{
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 1 << 16, ShutdownTimeout: 5 * time.Second,
		MaxBodyBytes: 1 << 16, MaxOAuthBodyBytes: 1 << 16, MaxRegistrationBodyBytes: 1 << 16, MaxFormBodyBytes: 1 << 14,
		MaxAdminBodyBytes: 1 << 18, MaxFormFields: 200,
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 15 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return &serverWorld{cfg: cfg, listener: listener, base: "http://" + listener.Addr().String(), client: client}
}

// start runs the server and returns what it returned once it stopped.
func (w *serverWorld) start(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() { done <- runServer(ctx, w.cfg, w.listener) }()
	return done
}

func (w *serverWorld) get(t *testing.T, path, host string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, w.base+path, nil)
	require.NoError(t, err)
	if host != "" {
		req.Host = host
	}
	resp, err := w.client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// waitUntilServing polls the liveness probe until the server answers, or fails when it stopped instead.
func (w *serverWorld) waitUntilServing(t *testing.T, done <-chan error) {
	t.Helper()
	require.Eventually(t, func() bool {
		select {
		case err := <-done:
			t.Errorf("the server stopped before it served: %v", err)
			return true
		default:
		}
		resp, err := w.client.Get(w.base + port.RouteHealth)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 20*time.Second, 50*time.Millisecond, "the server did not start serving")
}

// stopAndWait cancels the server and returns what it returned, failing when it does not stop.
func stopAndWait(t *testing.T, stop context.CancelFunc, done <-chan error) error {
	t.Helper()
	stop()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not stop")
		return nil
	}
}

func TestIntegration_TheServerStartsBootstrapsAndServesUntilItIsToldToStop(t *testing.T) {
	logs := captureLog(t)
	w := newServerWorld(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	done := w.start(ctx)
	w.waitUntilServing(t, done)

	status, _ := w.get(t, port.RouteReady, "")
	assert.Equal(t, http.StatusOK, status, "the database answers")
	status, keys := w.get(t, port.RouteWellKnownKeys, "admin.example.com")
	assert.Equal(t, http.StatusOK, status, "the administrative tenant was bootstrapped: it has a domain and keys")
	assert.Contains(t, keys, `"keys"`)
	status, _ = w.get(t, port.RouteWellKnownOpenIDConfig, "admin.example.com")
	assert.Equal(t, http.StatusOK, status)
	status, _ = w.get(t, port.RouteWellKnownOpenIDConfig, "nobody.example.com")
	assert.Equal(t, http.StatusNotFound, status, "a host that is no tenant is a 404 that says nothing")

	assert.NoError(t, stopAndWait(t, stop, done), "a requested stop is a clean one")

	_, err := w.client.Get(w.base + port.RouteHealth)
	assert.Error(t, err, "and it no longer answers")
	assert.Contains(t, logs.String(), "Starting background pruning worker")
	assert.Contains(t, logs.String(), "Starting background signing key maintenance worker")
	assert.Contains(t, logs.String(), "Database schemas are synchronized and verified.")
	assert.Eventually(t, func() bool {
		return strings.Contains(logs.String(), "Pruning worker stopped.") && strings.Contains(logs.String(), "Key maintenance worker stopped.")
	}, 5*time.Second, 20*time.Millisecond, "the workers stop with the server, and do not run on against a closed database")
}

// The limits of the configuration reach the HTTP adapter: a body over the limit of its class is refused before anything reads it.
func TestIntegration_TheBodyLimitsOfTheConfigurationAreTheOnesTheServerEnforces(t *testing.T) {
	captureLog(t)
	w := newServerWorld(t)
	w.cfg.HTTPServer.MaxFormBodyBytes = 2048
	ctx, stop := context.WithCancel(context.Background())
	done := w.start(ctx)
	w.waitUntilServing(t, done)
	defer func() { assert.NoError(t, stopAndWait(t, stop, done)) }()
	post := func(size int) int {
		req, err := http.NewRequest(http.MethodPost, w.base+port.RouteWebLogin, strings.NewReader("x="+strings.Repeat("a", size)))
		require.NoError(t, err)
		req.Host = "admin.example.com"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := w.client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusRequestEntityTooLarge, post(4096), "a form over the limit of the configuration is refused")
	assert.NotEqual(t, http.StatusRequestEntityTooLarge, post(100), "and one under it is not")
}

// /readyz is what a balancer asks before it sends traffic. It has to ask the database, or a node that lost it keeps its
// place in the pool and answers every request with an error. The handler is built from the dependencies exactly as the
// server builds it, over a pool the test can close, which is what a database that went away looks like to the server.
func TestIntegration_TheServerIsNotReadyWhenItsDatabaseGoesAwayAndStaysAlive(t *testing.T) {
	captureLog(t)
	w := newServerWorld(t)
	pool, err := pgxpool.New(context.Background(), w.cfg.Database.DSN())
	require.NoError(t, err)
	deps, err := wireDependencies(context.Background(), w.cfg, pool, nil)
	require.NoError(t, err)
	built, _, err := buildHandler(deps)
	require.NoError(t, err)
	serve := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		built.adapter.Router().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code, rec.Body.String()
	}
	status, _ := serve(port.RouteReady)
	require.Equal(t, http.StatusOK, status, "the database answers")

	pool.Close()

	status, body := serve(port.RouteReady)
	assert.Equal(t, http.StatusServiceUnavailable, status, "a node that lost its database is taken out of the pool")
	assert.Equal(t, "not ready", body)
	status, _ = serve(port.RouteHealth)
	assert.Equal(t, http.StatusOK, status, "and it is still alive: a restart is not what a lost database needs")
}

func TestIntegration_TheServerBootstrapsTheAdministrativeTenantOnceAndNotAgain(t *testing.T) {
	captureLog(t)
	w := newServerWorld(t)

	for i := range 2 {
		ctx, stop := context.WithCancel(context.Background())
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		w.listener, w.base = listener, "http://"+listener.Addr().String()
		done := w.start(ctx)
		w.waitUntilServing(t, done)

		status, _ := w.get(t, port.RouteWellKnownOpenIDConfig, "admin.example.com")
		assert.Equal(t, http.StatusOK, status, "start %d", i+1)

		require.NoError(t, stopAndWait(t, stop, done), "start %d", i+1)
	}
}

func TestIntegration_TheServerStopsAtOnceWhenItIsAlreadyToldToStop(t *testing.T) {
	captureLog(t)
	w := newServerWorld(t)
	ctx, stop := context.WithCancel(context.Background())
	stop()

	assert.NoError(t, stopAndWait(t, stop, w.start(ctx)))
}

// A server that stops has to give its connections back, or a deploy that restarts it leaves a pool's worth of them to
// the database for as long as the process lives. They are counted as the connections of this database, which nothing
// else of the test holds open but the admin connection that counts them.
func TestIntegration_TheServerGivesBackItsDatabaseConnectionsWhenItStops(t *testing.T) {
	captureLog(t)
	w := newServerWorld(t)
	admin, err := pgxpool.New(context.Background(), os.Getenv("SPREZZ_TEST_DATABASE_URL"))
	require.NoError(t, err)
	defer admin.Close()
	open := func() int {
		var n int
		require.NoError(t, admin.QueryRow(context.Background(),
			`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend' AND pid <> pg_backend_pid()`).Scan(&n))
		return n
	}
	before := open()
	ctx, stop := context.WithCancel(context.Background())
	done := w.start(ctx)
	w.waitUntilServing(t, done)
	assert.Greater(t, open(), before, "the server holds connections while it runs")

	require.NoError(t, stopAndWait(t, stop, done))

	assert.Eventually(t, func() bool { return open() <= before }, 5*time.Second, 50*time.Millisecond, "and gives them all back when it stops")
}

func TestIntegration_TheServerRefusesToStartAndSaysWhy(t *testing.T) {
	captureLog(t)
	cases := map[string]struct {
		change  func(w *serverWorld)
		message string
	}{
		"a database it cannot reach": {func(w *serverWorld) {
			w.cfg.Database.URL = "postgres://it:it@127.0.0.1:1/none?sslmode=disable&connect_timeout=2"
		}, "postgres"},
		"a DSN it cannot read":         {func(w *serverWorld) { w.cfg.Database.URL = "postgres://it:it@localhost:notaport/none" }, "parse the postgres configuration"},
		"a master key that is not one": {func(w *serverWorld) { w.cfg.MasterKey = "not-a-key" }, "cryptographic boundaries"},
		"a rate limit that cannot work": {func(w *serverWorld) {
			w.cfg.IdentityServer.RateLimit.Login = config.RateRuleConfig{Requests: 5}
		}, "rate limit configuration"},
		"a trusted proxy that is not an address": {func(w *serverWorld) { w.cfg.HTTPServer.TrustedProxies = []string{"not-an-address"} }, "trusted proxy configuration"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newServerWorld(t)
			tc.change(w)

			err := runServer(context.Background(), w.cfg, w.listener)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.message)
			assert.NotContains(t, err.Error(), oldMasterKey, "a key is never part of an error")
		})
	}
}

func TestIntegration_TheServerRefusesToStartWhereItCannotListen(t *testing.T) {
	captureLog(t)
	w := newServerWorld(t)
	// The server listens on every address, so the port is taken on every address: a socket on one address only can be
	// bound beside it on some systems.
	taken, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = taken.Close() })
	_, takenPort, err := net.SplitHostPort(taken.Addr().String())
	require.NoError(t, err)
	w.cfg.Port = takenPort
	// A server that did start would run until the context ends, and fail the test then instead of hanging it.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = runServer(ctx, w.cfg, nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot listen on")
}

// ---- the workers ----

// fakePruner counts the sweeps and fails the ones the test says to.
type fakePruner struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakePruner) PruneExpiredTokens(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func (f *fakePruner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestTokenPruningWorker_SweepsOnEveryTickAndReportsWhatItDid(t *testing.T) {
	logs := captureLog(t)
	pruner := &fakePruner{}
	ctx, stop := context.WithCancel(context.Background())

	startTokenPruningWorker(ctx, pruner, 10*time.Millisecond)

	require.Eventually(t, func() bool { return pruner.count() >= 2 }, 5*time.Second, 5*time.Millisecond, "it does not sweep once and stop")
	stop()
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "Pruning worker stopped.") }, 5*time.Second, 5*time.Millisecond, "and it stops with the server")
	assert.Contains(t, logs.String(), "Successfully pruned expired revoked tokens")
	assert.NotContains(t, logs.String(), "Error during background token/session pruning")

	swept := pruner.count()
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, swept, pruner.count(), "after it stopped it sweeps no more")
}

func TestTokenPruningWorker_AFailedSweepIsReportedAndTheNextOneStillRuns(t *testing.T) {
	logs := captureLog(t)
	pruner := &fakePruner{err: errors.New("database is down")}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	startTokenPruningWorker(ctx, pruner, 10*time.Millisecond)

	require.Eventually(t, func() bool { return pruner.count() >= 2 }, 5*time.Second, 5*time.Millisecond, "a failure does not end the worker")
	assert.Contains(t, logs.String(), "Error during background token/session pruning: database is down")
	assert.NotContains(t, logs.String(), "Successfully pruned")
}

// fakeSweeper counts the sweeps and fails the ones the test says to.
type fakeSweeper struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakeSweeper) Sweep(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func (f *fakeSweeper) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// The sessions are swept on every tick, before the pruning that removes the links of the sessions it ended.
func TestTokenPruningWorker_SweepsTheSessionsOnEveryTickAndTheFailureOfOneDoesNotSkipTheOther(t *testing.T) {
	logs := captureLog(t)
	pruner := &fakePruner{}
	sweeper := &fakeSweeper{err: errors.New("sweep failed")}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	startTokenPruningWorker(ctx, pruner, 10*time.Millisecond, sweeper)

	require.Eventually(t, func() bool { return sweeper.count() >= 2 && pruner.count() >= 2 }, 5*time.Second, 5*time.Millisecond,
		"a failed sweep does not stop the pruning, and the sweep runs on every tick")
	assert.Contains(t, logs.String(), "Error during background session sweep: sweep failed")
}

func TestTokenPruningWorker_AFailedPruneDoesNotStopTheSweep(t *testing.T) {
	captureLog(t)
	pruner := &fakePruner{err: errors.New("database is down")}
	sweeper := &fakeSweeper{}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	startTokenPruningWorker(ctx, pruner, 10*time.Millisecond, sweeper)

	require.Eventually(t, func() bool { return sweeper.count() >= 2 }, 5*time.Second, 5*time.Millisecond)
}

func TestKeyMaintenanceWorker_RunsRightAwayAndThenOnEveryTickAndSaysOnlyWhatItChanged(t *testing.T) {
	logs := captureLog(t)
	var mu sync.Mutex
	runs := 0
	signer := portmock.NewCryptoMock(t)
	signer.MaintainKeysMock.Set(func(_ context.Context, policy port.KeyPolicy) (port.KeyMaintenance, error) {
		mu.Lock()
		defer mu.Unlock()
		runs++
		assert.Equal(t, 15*time.Minute, policy.LeadTime, "the policy of the configuration is the one it runs with")
		if runs == 2 {
			return port.KeyMaintenance{Staged: 1, Activated: 2, Retired: 3}, nil
		}
		return port.KeyMaintenance{}, nil
	})
	count := func() int { mu.Lock(); defer mu.Unlock(); return runs }
	ctx, stop := context.WithCancel(context.Background())

	startKeyMaintenanceWorker(ctx, signer, port.KeyPolicy{RotationInterval: 24 * time.Hour, LeadTime: 15 * time.Minute, Retention: 72 * time.Hour}, 10*time.Millisecond)

	assert.GreaterOrEqual(t, count(), 1, "once before it returns: a node that just started follows storage at once")
	require.Eventually(t, func() bool { return count() >= 3 }, 5*time.Second, 5*time.Millisecond)
	stop()
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "Key maintenance worker stopped.") }, 5*time.Second, 5*time.Millisecond)
	assert.Equal(t, 1, strings.Count(logs.String(), "Signing keys: staged the next keys"), "only the run that did something is told")
	assert.Contains(t, logs.String(), "staged the next keys of 1 tenant(s), 2 key(s) started signing, 3 key(s) retired")
}

func TestKeyMaintenanceWorker_AFailedRunIsReportedAndTheNextOneStillRuns(t *testing.T) {
	logs := captureLog(t)
	var mu sync.Mutex
	runs := 0
	signer := portmock.NewCryptoMock(t)
	signer.MaintainKeysMock.Set(func(context.Context, port.KeyPolicy) (port.KeyMaintenance, error) {
		mu.Lock()
		defer mu.Unlock()
		runs++
		return port.KeyMaintenance{}, errors.New("storage is down")
	})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	startKeyMaintenanceWorker(ctx, signer, port.KeyPolicy{}, 10*time.Millisecond)

	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return runs >= 2 }, 5*time.Second, 5*time.Millisecond)
	assert.Contains(t, logs.String(), "Error during background signing key maintenance: storage is down")
}
