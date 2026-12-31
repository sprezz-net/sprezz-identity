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

// aMonthOfEvents makes the partitions of a past month and puts events in it, as the trail would hold them after that month.
func aMonthOfEvents(t *testing.T, s *PostgresStorage, tenant seededTenant, at time.Time, kinds ...model.AuditEventType) {
	t.Helper()
	ctx := context.Background()
	for _, class := range model.AuditRetentionClasses() {
		_, err := s.pool.Exec(ctx, `SELECT audit_event_log_ensure_partition($1, $2)`, string(class), at)
		require.NoError(t, err)
	}
	for _, kind := range kinds {
		require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, kind, at)))
	}
}

func TestIntegration_ANoisyPartitionExpiresBeforeAStandardOneOfTheSameMonth(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "expire.audit.example.com", false)
	at := monthsAgo(6)
	aMonthOfEvents(t, s, tenant, at, model.AccountLockedEvent, model.RateLimitExceededEvent, model.RateLimitExceededEvent)

	result, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 400*24*time.Hour, 90*24*time.Hour))

	require.NoError(t, err)
	assert.Equal(t, 1, result.PartitionsDropped, "six months is past 90 days and not past 400")
	require.Len(t, result.Purged, 1)
	assert.Equal(t, port.PurgedAudit{TenantID: tenant.id, Class: noisyOf, Rows: 2}, result.Purged[0], "counted per tenant before it was dropped")
	left, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, model.AccountLockedEvent, left[0].Type, "the event that is kept longer is still there")
}

func TestIntegration_AMonthIsDroppedOnlyWhenAllOfItIsPastTheRetention(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "edge.audit.example.com", false)
	at := monthsAgo(3)
	aMonthOfEvents(t, s, tenant, at, model.RateLimitExceededEvent)
	endOfMonth := time.Date(at.Year(), at.Month()+1, 1, 0, 0, 0, 0, time.UTC)

	before, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(endOfMonth.Add(89*24*time.Hour), 400*24*time.Hour, 90*24*time.Hour))
	require.NoError(t, err)
	after, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(endOfMonth.Add(90*24*time.Hour), 400*24*time.Hour, 90*24*time.Hour))
	require.NoError(t, err)

	assert.Zero(t, before.PartitionsDropped, "the last day of the month is not yet 90 days old")
	assert.Equal(t, 1, after.PartitionsDropped)
}

func TestIntegration_TheCountsOfADroppedPartitionAreOfEveryTenant(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	a := seedTenant(t, s, "a.drop.example.com", false)
	b := seedTenant(t, s, "b.drop.example.com", false)
	at := monthsAgo(6)
	aMonthOfEvents(t, s, a, at, model.RateLimitExceededEvent, model.RateLimitExceededEvent)
	aMonthOfEvents(t, s, b, at, model.RateLimitExceededEvent)

	result, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 400*24*time.Hour, 90*24*time.Hour))

	require.NoError(t, err)
	rows := map[string]int64{}
	for _, p := range result.Purged {
		rows[p.TenantID.String()] += p.Rows
	}
	assert.Equal(t, map[string]int64{a.id.String(): 2, b.id.String(): 1}, rows)
}

func TestIntegration_TheTrailOfADeletedTenantIsDroppedWithItsPartitionAndStillCounted(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "vanished.audit.example.com", false)
	aMonthOfEvents(t, s, tenant, monthsAgo(6), model.RateLimitExceededEvent)
	require.NoError(t, s.DeleteTenant(ctx, tenant.id))

	result, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 400*24*time.Hour, 90*24*time.Hour))

	require.NoError(t, err)
	require.Len(t, result.Purged, 1)
	assert.Equal(t, tenant.id, result.Purged[0].TenantID, "the tenant is gone, its uuid is what is left to count by")
}

func TestIntegration_ACurrentMonthIsNeverDropped(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "now.audit.example.com", false)
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.RateLimitExceededEvent, time.Now().UTC())))

	result, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 30*24*time.Hour, 30*24*time.Hour))

	require.NoError(t, err)
	assert.Zero(t, result.PartitionsDropped)
	left, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	assert.Len(t, left, 1)
}

func TestIntegration_ANodeThatCannotTakeTheLockSkipsTheRun(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	holder, err := s.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(ctx) }()
	var got bool
	require.NoError(t, holder.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, auditMaintenanceLock).Scan(&got))
	require.True(t, got)

	result, err := maintenance(s).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 400*24*time.Hour, 90*24*time.Hour))

	require.NoError(t, err)
	assert.True(t, result.Skipped)
}

// In the tests the connection owns the schema, so it is exposed: the check has to say so. The deployment test of the role
// split (a server role with INSERT and SELECT only) needs a role to be created, which the blueprint does by hand.
func TestIntegration_AnOwnerRoleIsReportedAsAbleToChangeTheTrail(t *testing.T) {
	s := newIntegrationStorage(t)

	exposures, err := s.AuditTrailExposures(context.Background())

	require.NoError(t, err)
	assert.Contains(t, exposures, "update")
	assert.Contains(t, exposures, "delete")
	assert.Contains(t, exposures, "truncate")
	assert.Contains(t, exposures, "owns the table")
}

// What is dropped is found by name in the catalogue, so a schema next to the one of the server must never be reached.
func TestIntegration_MaintenanceNeverTouchesThePartitionsOfAnotherSchema(t *testing.T) {
	ctx := context.Background()
	url := integrationURL(t)
	mine := newIntegrationStorage(t)
	theirs := newIntegrationStorage(t) // a second migrated schema in the same database
	tenant := seedTenant(t, theirs, "other.schema.example.com", false)
	aMonthOfEvents(t, theirs, tenant, monthsAgo(6), model.RateLimitExceededEvent)
	_ = url

	result, err := maintenance(mine).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 400*24*time.Hour, 90*24*time.Hour))

	require.NoError(t, err)
	assert.Zero(t, result.PartitionsDropped, "nothing expired in this schema")
	left, err := theirs.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	assert.Len(t, left, 1, "the events of the other schema are still there")
}
