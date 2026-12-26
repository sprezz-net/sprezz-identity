package http

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// ServerSettings are the limits on how long a client may take and how much it may send. Every duration must be set: in
// net/http a zero means no limit, so the configuration refuses a zero before it gets here.
type ServerSettings struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	// ShutdownTimeout is how long requests already being served have to finish once the server is told to stop.
	ShutdownTimeout time.Duration
}

// NewServer builds the http.Server for a handler. The timeouts close the slowloris hole: without ReadHeaderTimeout a
// client that sends its headers a byte at a time holds a connection (and a goroutine) open for ever.
func NewServer(addr string, handler http.Handler, s ServerSettings) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: s.ReadHeaderTimeout,
		ReadTimeout:       s.ReadTimeout,
		WriteTimeout:      s.WriteTimeout,
		IdleTimeout:       s.IdleTimeout,
		MaxHeaderBytes:    s.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
}

// Serve runs the server on the listener until ctx is cancelled (a SIGTERM during a deploy, for instance), then stops it
// gracefully: no new connections are taken, and requests already being served get up to shutdownTimeout to finish, so a
// token exchange is not cut off half-way. It returns nil after a clean stop, and the error of the server or of the
// shutdown otherwise.
func Serve(ctx context.Context, server *http.Server, listener net.Listener, shutdownTimeout time.Duration) error {
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()

	select {
	case err := <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	// The context that told us to stop is done, so the shutdown gets a fresh one with its own limit.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		// Requests that did not finish in time are cut off; say so, and do not leave connections behind.
		_ = server.Close()
		return err
	}
	if err := <-served; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
