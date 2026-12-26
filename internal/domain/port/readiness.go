package port

import "context"

// ReadinessChecker says whether the server can do its work right now, which is whether what it depends on answers. It
// is what a load balancer or an orchestrator asks before it sends traffic. A nil error is ready; any error is not, and
// what it says is for the log, never for the client.
type ReadinessChecker interface {
	Ready(ctx context.Context) error
}
