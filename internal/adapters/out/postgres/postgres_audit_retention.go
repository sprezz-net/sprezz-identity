package postgres

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// auditMaintenanceLock is the advisory lock that lets one node at a time run the maintenance of the audit trail.
const auditMaintenanceLock int64 = 0x5350525a41554454 // "SPRZAUDT"

var _ port.AuditRetention = (*AuditMaintenance)(nil)

// AuditMaintenance creates and drops the partitions of the audit trail. It runs on a pool of its own, under the database
// role that owns the table: the role of the server has no right to do either, so that a compromised server cannot drop the
// evidence of what it did.
type AuditMaintenance struct {
	pool *pgxpool.Pool
}

// NewAuditMaintenance uses a pool of the maintenance role.
func NewAuditMaintenance(pool *pgxpool.Pool) *AuditMaintenance { return &AuditMaintenance{pool: pool} }

// partitionName is what audit_event_log_ensure_partition names a partition: class and month.
var partitionName = regexp.MustCompile(`^audit_event_log_(standard|noisy)_(\d{6})$`)

type auditPartition struct {
	name  string
	class model.AuditRetentionClass
	// end is the first moment after the month of the partition.
	end time.Time
}

// MaintainAuditPartitions creates the partitions that are due and drops those that have expired, in one transaction that
// holds the maintenance lock. A node that cannot get the lock has nothing to do: another one is doing it.
func (m *AuditMaintenance) MaintainAuditPartitions(ctx context.Context, plan port.AuditMaintenancePlan) (port.AuditMaintenanceResult, error) {
	var result port.AuditMaintenanceResult
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return result, fmt.Errorf("storage: failed to begin the audit maintenance transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, auditMaintenanceLock).Scan(&locked); err != nil {
		return result, fmt.Errorf("storage: failed to take the audit maintenance lock: %w", err)
	}
	if !locked {
		result.Skipped = true
		return result, nil
	}
	if err := ensureAuditPartitions(ctx, tx, plan); err != nil {
		return result, err
	}
	if err := dropExpiredAuditPartitions(ctx, tx, plan, &result); err != nil {
		return result, err
	}
	if err := tx.Commit(ctx); err != nil {
		return result, fmt.Errorf("storage: failed to commit the audit maintenance: %w", err)
	}
	return result, nil
}

func ensureAuditPartitions(ctx context.Context, tx pgx.Tx, plan port.AuditMaintenancePlan) error {
	now := plan.Now.UTC()
	for _, class := range model.AuditRetentionClasses() {
		for i := 0; i <= plan.MonthsAhead; i++ {
			moment := time.Date(now.Year(), now.Month()+time.Month(i), 1, 0, 0, 0, 0, time.UTC)
			if _, err := tx.Exec(ctx, `SELECT audit_event_log_ensure_partition($1, $2)`, string(class), moment); err != nil {
				return fmt.Errorf("storage: failed to create the audit partition of %s for %s: %w", class, moment.Format("2006-01"), err)
			}
		}
	}
	return nil
}

func dropExpiredAuditPartitions(ctx context.Context, tx pgx.Tx, plan port.AuditMaintenancePlan, result *port.AuditMaintenanceResult) error {
	partitions, err := listAuditPartitions(ctx, tx)
	if err != nil {
		return err
	}
	for _, p := range partitions {
		cutoff, ok := plan.Cutoffs[p.class]
		if !ok || p.end.After(cutoff) {
			continue // not expired as a whole, or a class without a cutoff: nothing is dropped
		}
		purged, err := countAuditPartition(ctx, tx, p)
		if err != nil {
			return err
		}
		// The name comes from the catalogue and matched partitionName, and is quoted all the same.
		if _, err := tx.Exec(ctx, "DROP TABLE "+pgx.Identifier{p.name}.Sanitize()); err != nil {
			return fmt.Errorf("storage: failed to drop the audit partition %s: %w", p.name, err)
		}
		result.PartitionsDropped++
		result.Purged = append(result.Purged, purged...)
	}
	return nil
}
