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

// The OAuth events split by how they are kept: what a client does that works is standard, and the refusals an attacker can
// repeat are noisy. A mistake here keeps attacker-made rows for 400 days, or a record of real issuance for 90.
func TestIntegration_TheOAuthEventsAreStoredInTheClassOfTheirKind(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "oauth.audit.example.com", false)
	now := time.Now().UTC()
	standard := []model.AuditEventType{model.RequestAuthorizationCodeEvent, model.PushedAuthorizationRequestEvent, model.IssueTokenEvent}
	noisy := []model.AuditEventType{model.AuthorizationDeniedEvent, model.IssueTokenFailedEvent}
	for _, kind := range append(append([]model.AuditEventType{}, standard...), noisy...) {
		require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, kind, now)))
	}

	var inStandard, inNoisy int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_standard`).Scan(&inStandard))
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_noisy`).Scan(&inNoisy))

	assert.Equal(t, len(standard), inStandard)
	assert.Equal(t, len(noisy), inNoisy)
	onlyIssued, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id, Type: model.IssueTokenEvent})
	require.NoError(t, err)
	assert.Len(t, onlyIssued, 1, "a success and its refusal are two names, each readable on its own")
}
