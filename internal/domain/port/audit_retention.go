package port

import (
	"context"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// AuditMaintenancePlan is what one maintenance run of the audit trail has to do.
type AuditMaintenancePlan struct {
	// Now is the moment of the run. The partitions of this month and of MonthsAhead more are created.
	Now         time.Time
	MonthsAhead int
	// Cutoffs says, per class, how old an event may be. A monthly partition is dropped when the whole of it is older than
	// the cutoff of its class, so an event is kept up to a month longer than the retention.
	Cutoffs map[model.AuditRetentionClass]time.Time
}

// PurgedAudit is how many events of a tenant were dropped with a partition.
type PurgedAudit struct {
	// TenantID is the tenant the events were about; the tenant may be deleted by now.
	TenantID uuid.UUID
	Class    model.AuditRetentionClass
	Rows     int64
}

// AuditMaintenanceResult is what a run did.
type AuditMaintenanceResult struct {
	// Skipped is true when another node was doing the run, so nothing was done here.
	Skipped bool
	// PartitionsDropped is how many partitions were dropped.
	PartitionsDropped int
	Purged            []PurgedAudit
}

// AuditRetention creates and drops the partitions of the audit trail. It is the only way events leave the trail, and the
// only code that needs more rights on it than the server has: it runs under its own database role.
type AuditRetention interface {
	MaintainAuditPartitions(ctx context.Context, plan AuditMaintenancePlan) (AuditMaintenanceResult, error)
}

// AuditProtection reports how the database role of the server could change the audit trail, which is nothing when the
// role split is in place. An empty answer means the trail is protected.
type AuditProtection interface {
	AuditTrailExposures(ctx context.Context) ([]string, error)
}
