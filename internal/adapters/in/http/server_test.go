package http

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Server: slow clients are cut off, and a stop waits for requests in flight
// =============================================================================

// quickSettings are real settings made short, so that a test about a timeout takes a fraction of a second.
func quickSettings() ServerSettings {
	return ServerSettings{
		ReadHeaderTimeout: 300 * time.Millisecond, ReadTimeout: 600 * time.Millisecond, WriteTimeout: 2 * time.Second,
		IdleTimeout: 400 * time.Millisecond, MaxHeaderBytes: 8 << 10, ShutdownTimeout: 2 * time.Second,
	}
}

// onlyHeaderTimeout is quickSettings with every other time limit made long, so that a test that passes can only have been
// ended by ReadHeaderTimeout: with ReadTimeout (and the client's own wait) out of the way, removing the header timeout
// makes the connection stay open.
func onlyHeaderTimeout() ServerSettings {
	s := quickSettings()
	s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = time.Minute, time.Minute, time.Minute
	return s
}

// onlyIdleTimeout is the same for IdleTimeout.
func onlyIdleTimeout() ServerSettings {
	s := quickSettings()
	s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout = time.Minute, time.Minute, time.Minute
	return s
}

// startServer serves handler with NewServer on a real local port. It returns the address, what stops the server and the
// channel that reports how Serve ended.
func startServer(t *testing.T, handler http.Handler, s ServerSettings) (addr string, stop context.CancelFunc, served <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, NewServer(listener.Addr().String(), handler, s), listener, s.ShutdownTimeout)
	}()
	t.Cleanup(cancel)
	return listener.Addr().String(), cancel, done
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })

// closedWithin waits for the server to answer or close the connection. It reports whether that happened within limit
// (false means the server was still waiting on us) and how long it took.
func closedWithin(conn net.Conn, limit time.Duration) (bool, time.Duration) {
	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(limit))
	_, err := conn.Read(make([]byte, 1024))
	var netErr net.Error
	timedOut := errors.As(err, &netErr) && netErr.Timeout()
	return !timedOut, time.Since(start)
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// The attack ReadHeaderTimeout exists for: a client that starts a request and never finishes its headers. Without the
// timeout the server waits for ever and the connection is never closed.
func TestServer_AClientThatNeverFinishesItsHeadersIsCutOff(t *testing.T) {
	addr, _, _ := startServer(t, okHandler, onlyHeaderTimeout())
	conn := dial(t, addr)
	_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ") // no end of headers, ever

	require.NoError(t, err)
	closed, took := closedWithin(conn, 3*time.Second)

	assert.True(t, closed, "the server must give up on a client that stalls in the headers")
	assert.Less(t, took, 2*time.Second, "and do so near the header timeout (300ms), not at some later limit")
}

// A client that drips its headers one byte at a time never goes quiet for long, but it cannot finish them in time: the
// deadline is for the whole header, not for each read.
func TestServer_AClientThatDripsItsHeadersIsCutOff(t *testing.T) {
	addr, _, _ := startServer(t, okHandler, onlyHeaderTimeout())
	conn := dial(t, addr)
	request := "GET / HTTP/1.1\r\nHost: x\r\nX-Padding: " + strings.Repeat("a", 200) + "\r\n\r\n"
	start := time.Now()

	var cut bool
	for i := 0; i < len(request) && time.Since(start) < 3*time.Second; i++ {
		if _, err := conn.Write([]byte{request[i]}); err != nil {
			cut = true
			break
		}
		time.Sleep(10 * time.Millisecond) // over 2s for the whole request: far past the 300ms limit
	}
	if !cut { // a write can still succeed into the buffer after the server closed; the read tells
		cut, _ = closedWithin(conn, time.Second)
	}

	assert.True(t, cut, "a client that takes longer than the header timeout is cut off, however steadily it sends")
}

// A client that sends complete headers but never the body it promised is bounded by ReadTimeout.
func TestServer_AClientThatNeverSendsTheBodyItPromisedIsCutOff(t *testing.T) {
	reached := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
		_, _ = io.ReadAll(r.Body) // blocks until the body arrives or the read deadline passes
	})
	addr, _, _ := startServer(t, handler, quickSettings())
	conn := dial(t, addr)
	_, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nonly a few bytes")

	require.NoError(t, err)
	closed, took := closedWithin(conn, 3*time.Second)

	assert.Len(t, reached, 1, "the headers were fine, so the handler ran")
	assert.True(t, closed)
	assert.Less(t, took, 2*time.Second, "and the body wait ended near ReadTimeout (600ms)")
}

// An idle keep-alive connection is closed after IdleTimeout, so a client cannot hold connections open by doing nothing.
func TestServer_AnIdleKeepAliveConnectionIsClosed(t *testing.T) {
	addr, _, _ := startServer(t, okHandler, onlyIdleTimeout())
	conn := dial(t, addr)
	_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	require.NoError(t, err)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err = conn.Read(make([]byte, 1024)) // the answer
	require.NoError(t, err)

	closed, took := closedWithin(conn, 3*time.Second) // now say nothing

	assert.True(t, closed)
	assert.Less(t, took, 2*time.Second, "closed near IdleTimeout (400ms)")
}

func TestServer_HeadersOverTheLimitAreRefused(t *testing.T) {
	addr, _, _ := startServer(t, okHandler, quickSettings())

	resp, err := http.Get("http://" + addr + "/")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "a normal request passes")

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	require.NoError(t, err)
	req.Header.Set("X-Huge", strings.Repeat("a", 64<<10)) // far over the 8 KiB limit
	resp, err = http.DefaultClient.Do(req)
	if err == nil { // the server may also just close the connection
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusRequestHeaderFieldsTooLarge, resp.StatusCode)
	}
}

func TestServer_NewServerCarriesEverySetting(t *testing.T) {
	s := quickSettings()

	server := NewServer(":1234", okHandler, s)

	assert.Equal(t, ":1234", server.Addr)
	assert.Equal(t, s.ReadHeaderTimeout, server.ReadHeaderTimeout)
	assert.Equal(t, s.ReadTimeout, server.ReadTimeout)
	assert.Equal(t, s.WriteTimeout, server.WriteTimeout)
	assert.Equal(t, s.IdleTimeout, server.IdleTimeout)
	assert.Equal(t, s.MaxHeaderBytes, server.MaxHeaderBytes)
	assert.NotNil(t, server.ErrorLog)
}

// =============================================================================
// Graceful stop: a request in flight is finished, a new one is not taken
// =============================================================================

// slowHandler answers after a delay, and tells the test when it has started.
func slowHandler(started chan<- struct{}, delay time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		time.Sleep(delay)
		_, _ = io.WriteString(w, "finished")
	})
}

// The point of a graceful stop: a token exchange that is half-way when the server is told to stop is completed.
func TestServer_AStopWaitsForARequestThatIsBeingServed(t *testing.T) {
	started := make(chan struct{}, 1)
	addr, stop, served := startServer(t, slowHandler(started, 500*time.Millisecond), quickSettings())
	answers := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/")
		if err != nil {
			answers <- "error: " + err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		answers <- string(body)
	}()
	<-started // the request is now being served

	stop() // SIGTERM

	select {
	case answer := <-answers:
		assert.Equal(t, "finished", answer, "the request that was being served got its answer")
	case <-time.After(5 * time.Second):
		t.Fatal("the request never finished")
	}
	select {
	case err := <-served:
		assert.NoError(t, err, "a clean stop is not an error")
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not stop after its request finished")
	}
}

// Close would drop the connection of a request that is being served; Shutdown leaves it alone. The handler here answers
// only after the stop was ordered and has returned from Serve's first select, which is what tells the two apart.
func TestServer_AStopDoesNotDropTheConnectionOfARequestBeingServed(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "finished")
	})
	addr, stop, served := startServer(t, handler, quickSettings())
	result := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
		result <- err
	}()
	<-started

	stop()
	time.Sleep(200 * time.Millisecond) // long enough for a Close to have dropped the connection
	close(release)

	select {
	case err := <-result:
		assert.NoError(t, err, "the connection survived the stop and the client got its answer")
	case <-time.After(5 * time.Second):
		t.Fatal("the request never finished")
	}
	assert.NoError(t, <-served)
}

func TestServer_AfterAStopNoNewConnectionIsTaken(t *testing.T) {
	addr, stop, served := startServer(t, okHandler, quickSettings())
	stop()
	require.NoError(t, <-served)

	_, err := net.DialTimeout("tcp", addr, time.Second)

	assert.Error(t, err, "the listener is closed")
}

// A request that does not finish within the shutdown time is cut off, and the stop reports it instead of hanging.
func TestServer_ARequestThatOutlastsTheShutdownTimeIsCutOff(t *testing.T) {
	s := quickSettings()
	s.ShutdownTimeout = 200 * time.Millisecond
	s.WriteTimeout = 10 * time.Second
	started := make(chan struct{}, 1)
	addr, stop, served := startServer(t, slowHandler(started, 3*time.Second), s)
	go func() {
		if resp, err := http.Get("http://" + addr + "/"); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started
	began := time.Now()

	stop()

	select {
	case err := <-served:
		assert.ErrorIs(t, err, context.DeadlineExceeded, "the stop says the request did not finish in time")
		assert.Less(t, time.Since(began), 2*time.Second, "and does not wait for the slow request")
	case <-time.After(5 * time.Second):
		t.Fatal("the stop hung on a request that never finishes")
	}
}

func TestServer_AListenerThatFailsIsReported(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_ = listener.Close() // serving on a closed listener fails at once

	err = Serve(t.Context(), NewServer("x", okHandler, quickSettings()), listener, time.Second)

	assert.Error(t, err)
}
