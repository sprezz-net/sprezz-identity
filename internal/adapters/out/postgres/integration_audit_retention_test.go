package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	standardOf = model.AuditRetentionStandard
	noisyOf    = model.AuditRetentionNoisy
)

// maintenance is the maintenance role of the tests: the connection of the test, which owns the throwaway schema.
func maintenance(s *PostgresStorage) *AuditMaintenance { return NewAuditMaintenance(s.pool) }

func monthsAgo(n int) time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month()-time.Month(n), 15, 12, 0, 0, 0, time.UTC)
}

func planAt(now time.Time, standard, noisy time.Duration) port.AuditMaintenancePlan {
	return port.AuditMaintenancePlan{Now: now, MonthsAhead: 3, Cutoffs: map[model.AuditRetentionClass]time.Time{
		standardOf: now.Add(-standard), noisyOf: now.Add(-noisy),
	}}
}

func partitionsOf(t *testing.T, s *PostgresStorage) []string {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname IN ('audit_event_log_standard', 'audit_event_log_noisy') AND c.relnamespace = p.relnamespace AND p.relnamespace = current_schema()::regnamespace ORDER BY 1`)
	require.NoError(t, err)
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		require.NoError(t, rows.Scan(&n))
		names = append(names, n)
	}
	return names
}

func TestIntegration_TheMigrationMakesThePartitionsOfTheComingMonths(t *testing.T) {
	s := newIntegrationStorage(t)

	parts := partitionsOf(t, s)

	assert.Len(t, parts, 8, "this month and three more, for both classes")
	thisMonth := time.Now().UTC().Format("200601")
	assert.Contains(t, parts, "audit_event_log_standard_"+thisMonth)
	assert.Contains(t, parts, "audit_event_log_noisy_"+thisMonth)
}

func TestIntegration_EventsGoToThePartitionOfTheirClass(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "class.audit.example.com", false)
	now := time.Now().UTC()
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.AccountLockedEvent, now)))
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.RateLimitExceededEvent, now)))

	count := func(table string) int {
		var n int
		require.NoError(t, s.pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n))
		return n
	}

	assert.Equal(t, 1, count("audit_event_log_standard"))
	assert.Equal(t, 1, count("audit_event_log_noisy"))
	all, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	assert.Len(t, all, 2, "one read sees both classes")
}

func TestIntegration_AnEventOfAMonthWithoutAPartitionIsRefusedNotLost(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "gap.audit.example.com", false)

	err := s.AppendAuditEvent(ctx, auditEventFor(tenant, model.AccountLockedEvent, monthsAgo(24)))

	assert.Error(t, err, "the caller hears it, and the log copy of the event exists")
}

func TestIntegration_TheTrailRefusesEveryChangeIncludingTruncate(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "strict.audit.example.com", false)
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.AccountLockedEvent, time.Now().UTC())))

	_, err := s.pool.Exec(ctx, `UPDATE audit_event_log SET outcome = 'success'`)
	assert.ErrorContains(t, err, "append-only")
	_, err = s.pool.Exec(ctx, `DELETE FROM audit_event_log`)
	assert.ErrorContains(t, err, "append-only")
	_, err = s.pool.Exec(ctx, `TRUNCATE audit_event_log`)
	assert.ErrorContains(t, err, "append-only")
	_, err = s.pool.Exec(ctx, `SELECT set_config('sprezz.audit_purge', 'on', false)`)
	require.NoError(t, err)
	_, err = s.pool.Exec(ctx, `DELETE FROM audit_event_log`)
	assert.ErrorContains(t, err, "append-only", "the old purge switch opens nothing any more")
}

func TestIntegration_MaintenanceCreatesThePartitionsOfTheMonthsAhead(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	future := time.Now().UTC().AddDate(0, 5, 0)

	result, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(future, 400*24*time.Hour, 90*24*time.Hour))

	require.NoError(t, err)
	assert.False(t, result.Skipped)
	assert.Contains(t, partitionsOf(t, s), "audit_event_log_standard_"+future.AddDate(0, 3, 0).Format("200601"))
	_, err = maintenance(s).MaintainAuditPartitions(ctx, planAt(future, 400*24*time.Hour, 90*24*time.Hour))
	assert.NoError(t, err, "running it again finds the work done")
}
