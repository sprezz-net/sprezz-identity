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

// The refusals an attacker can make at will are stored in the noisy partitions, which are kept for a shorter time, and all
// four are readable in the trail of the tenant they were written for.
func TestIntegration_TheRefusalEventsAreStoredInTheNoisyPartitionsAndReadBackPerTenant(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "refusals.audit.example.com", false)
	now := time.Now().UTC()
	kinds := []model.AuditEventType{
		model.RedirectURIRejectedEvent, model.UnknownHostRefusedEvent, model.CrossSiteRequestRefusedEvent, model.OversizedRequestRefusedEvent,
	}
	for _, kind := range kinds {
		require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, kind, now)))
	}

	var noisy, standard int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_noisy`).Scan(&noisy))
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_standard`).Scan(&standard))

	assert.Equal(t, 4, noisy, "kept 90 days and not 400: an attacker can make these at will")
	assert.Zero(t, standard)
	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	assert.Len(t, got, 4)
}
