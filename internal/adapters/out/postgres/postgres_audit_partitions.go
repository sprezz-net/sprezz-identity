package postgres

import (
	"context"
	"fmt"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// listAuditPartitions reads the monthly partitions from the catalogue, by their names. It looks in the current schema only:
// a table of another schema that happens to be named like a partition is never listed, and so never dropped.
func listAuditPartitions(ctx context.Context, tx pgx.Tx) ([]auditPartition, error) {
	rows, err := tx.Query(ctx, `
		SELECT c.relname
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname IN ('audit_event_log_standard', 'audit_event_log_noisy')
		  AND c.relnamespace = p.relnamespace
		  AND p.relnamespace = current_schema()::regnamespace`)
	if err != nil {
		return nil, fmt.Errorf("storage: failed to list the audit partitions: %w", err)
	}
	defer rows.Close()
	var out []auditPartition
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("storage: failed to read an audit partition: %w", err)
		}
		if p, ok := parseAuditPartition(name); ok {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

func parseAuditPartition(name string) (auditPartition, bool) {
	m := partitionName.FindStringSubmatch(name)
	if m == nil {
		return auditPartition{}, false
	}
	month, err := time.Parse("200601", m[2])
	if err != nil {
		return auditPartition{}, false
	}
	return auditPartition{name: name, class: model.AuditRetentionClass(m[1]), end: month.AddDate(0, 1, 0)}, true
}

// countAuditPartition says how many events of each tenant a partition holds, before it is dropped.
func countAuditPartition(ctx context.Context, tx pgx.Tx, p auditPartition) ([]port.PurgedAudit, error) {
	rows, err := tx.Query(ctx, "SELECT tenant_uuid, count(*) FROM "+pgx.Identifier{p.name}.Sanitize()+" GROUP BY tenant_uuid")
	if err != nil {
		return nil, fmt.Errorf("storage: failed to count the audit partition %s: %w", p.name, err)
	}
	defer rows.Close()
	var out []port.PurgedAudit
	for rows.Next() {
		var tenant uuid.UUID
		var n int64
		if err := rows.Scan(&tenant, &n); err != nil {
			return nil, fmt.Errorf("storage: failed to read the count of %s: %w", p.name, err)
		}
		out = append(out, port.PurgedAudit{TenantID: tenant, Class: p.class, Rows: n})
	}
	return out, rows.Err()
}
