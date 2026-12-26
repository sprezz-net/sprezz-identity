package http

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// readinessTimeout bounds how long a probe waits for the database. A database that does not answer in this time is not
// ready, and the probe must never hang with it.
const readinessTimeout = 2 * time.Second

// WithReadiness says what /readyz asks. Without it the server reports itself ready as soon as it runs, which is what
// /healthz does always. Call it before Router is used.
func (h *HttpAdapter) WithReadiness(c port.ReadinessChecker) *HttpAdapter {
	h.readiness = c
	return h
}

// isProbe is whether the path is one of the probes. They are answered before the host is looked at: a probe comes from a
// load balancer or an orchestrator, whose Host is an address or a service name and is no tenant.
func isProbe(path string) bool {
	return path == port.RouteHealth || path == port.RouteReady
}

// serveProbe answers a probe. It says nothing about the server: no version, no tenant, no host, no reason. What is wrong
// is in the log.
//
//   - /healthz is liveness: the process is up and serving. It touches nothing, so a database that is down does not make an
//     orchestrator restart a server that would be fine again when the database is back.
//   - /readyz is readiness: the database answers. A server that is not ready is taken out of rotation, not restarted.
func (h *HttpAdapter) serveProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(model.HeaderContentType, model.ContentTypePlainText)

	if r.URL.Path == port.RouteReady && h.readiness != nil {
		ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
		defer cancel()
		if err := h.readiness.Ready(ctx); err != nil {
			slog.Error("readiness check failed", "err", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready"))
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}
