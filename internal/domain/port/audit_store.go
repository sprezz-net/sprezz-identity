package port

import (
	"context"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// AuditQuery selects events of one tenant. The tenant is never optional: the trail is read per tenant, from the session
// of the person who reads it, and there is no way to ask for the events of every tenant.
type AuditQuery struct {
	TenantID uuid.UUID
	// Type and Outcome narrow the result when set.
	Type    model.AuditEventType
	Outcome model.AuditOutcome
	// Before pages back in time: only events older than it. Zero means from now.
	Before time.Time
	// Limit is how many events at most; it is capped by the store.
	Limit int
}

// AuditStore keeps the audit trail. It only appends and reads: an event is never changed or removed through it.
type AuditStore interface {
	AppendAuditEvent(ctx context.Context, event AuditEvent) error
	ListAuditEvents(ctx context.Context, query AuditQuery) ([]AuditEvent, error)
}
