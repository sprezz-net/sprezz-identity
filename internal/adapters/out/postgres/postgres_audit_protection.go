package postgres

import (
	"context"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/port"
)

var _ port.AuditProtection = (*PostgresStorage)(nil)

// AuditTrailExposures lists what the database role of the server may do to the audit trail beyond adding to it and reading
// it: change or delete a row, truncate it, or own it (which allows dropping partitions). It is empty when the role split of
// the blueprint (section 8.12) is in place.
func (s *PostgresStorage) AuditTrailExposures(ctx context.Context) ([]string, error) {
	var exposures []string
	for _, privilege := range []string{"UPDATE", "DELETE", "TRUNCATE"} {
		var has bool
		if err := s.db().QueryRow(ctx, `SELECT has_table_privilege(current_user, 'audit_event_log', $1)`, privilege).Scan(&has); err != nil {
			return nil, fmt.Errorf("storage: failed to check the privileges on the audit trail: %w", err)
		}
		if has {
			exposures = append(exposures, strings.ToLower(privilege))
		}
	}
	var owns bool
	err := s.db().QueryRow(ctx, `
		SELECT COALESCE(bool_or(pg_has_role(current_user, tableowner, 'USAGE')), FALSE)
		FROM pg_tables WHERE tablename = 'audit_event_log' AND schemaname = current_schema()`).Scan(&owns)
	if err != nil {
		return nil, fmt.Errorf("storage: failed to check the owner of the audit trail: %w", err)
	}
	if owns {
		exposures = append(exposures, "owns the table")
	}
	return exposures, nil
}
