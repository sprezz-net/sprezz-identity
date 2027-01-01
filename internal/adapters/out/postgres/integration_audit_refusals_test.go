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

// A revocation that did something is kept like any action of a client; one that did nothing, or was refused, is what a
// client can repeat at will, and is kept for the shorter time. Read back per tenant, each on its own name.
func TestIntegration_TheRevocationEventsAreStoredInTheClassOfTheirKind(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "revoke.audit.example.com", false)
	now := time.Now().UTC()
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.RevokeTokenEvent, now)))
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.RevokeTokenFailedEvent, now)))

	var inStandard, inNoisy int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_standard WHERE event_type = 'RevokeTokenEvent'`).Scan(&inStandard))
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_noisy WHERE event_type = 'RevokeTokenFailedEvent'`).Scan(&inNoisy))

	assert.Equal(t, 1, inStandard)
	assert.Equal(t, 1, inNoisy)
}

// The refresh token is revoked in the database, the family with it, and what belongs to another tenant or another client is
// left alone: the three checks of ProcessTokenRevocation, on the real store and not the memory one.
func TestIntegration_RevokingARefreshTokenThroughTheStorageTakesItsFamilyOnly(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	a := seedTenant(t, s, "a.revoke.example.com", false)
	b := seedTenant(t, s, "b.revoke.example.com", false)
	mine, child, theirs := storedRefreshToken(a, "rt-mine"), storedRefreshToken(a, "rt-child"), storedRefreshToken(b, "rt-theirs")
	child.TokenFamilyID = mine.TokenFamilyID
	for _, token := range []model.RefreshToken{mine, child, theirs} {
		require.NoError(t, s.SaveRefreshToken(ctx, token))
	}

	got, err := s.GetRefreshToken(ctx, "rt-theirs")
	require.NoError(t, err)
	assert.Equal(t, b.id, got.TenantID, "the tenant that the service compares with the one of the request")
	assert.Equal(t, "client", got.ClientID, "and the client")

	require.NoError(t, s.RevokeRefreshTokenFamily(ctx, mine.TokenFamilyID))

	_, err = s.GetRefreshToken(ctx, "rt-child")
	assert.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetRefreshToken(ctx, "rt-theirs")
	assert.NoError(t, err, "another tenant is untouched")
}

// The refusals of the two calls that a resource server makes on every request are noisy; a client that was registered is a
// fact that is kept. The successes of the two calls are not events at all.
func TestIntegration_TheIntrospectionUserInfoAndRegistrationEventsAreStoredInTheClassOfTheirKind(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "reads.audit.example.com", false)
	now := time.Now().UTC()
	for _, kind := range []model.AuditEventType{model.IntrospectTokenFailedEvent, model.UserInfoRequestFailedEvent, model.DynamicClientRegisteredEvent} {
		require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, kind, now)))
	}

	var inStandard, inNoisy int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_standard WHERE event_type = 'DynamicClientRegisteredEvent'`).Scan(&inStandard))
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_log_noisy WHERE event_type IN ('IntrospectTokenFailedEvent', 'UserInfoRequestFailedEvent')`).Scan(&inNoisy))

	assert.Equal(t, 1, inStandard)
	assert.Equal(t, 2, inNoisy)
}
