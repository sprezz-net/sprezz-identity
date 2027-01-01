package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditEventFor(tenant seededTenant, kind model.AuditEventType, at time.Time) port.AuditEvent {
	return port.AuditEvent{
		EventID: uuid.New(), TenantID: tenant.id, TenantDomain: "audit.example.com", Type: kind, OccurredAt: at,
		Outcome: model.AuditOutcomeDenied, Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorClient, ID: "client-1"},
		ClientID: "client-1", Source: port.RequestSource{IP: "203.0.113.7", UserAgent: "ua", RequestID: "r1"},
		AAL: 2, IAL: 1, ACR: "urn:acr:2", Reason: "bad_secret",
		Changes: []model.AttributeChange{{Attribute: "email", Old: "a@example.com", New: "b@example.com"}},
		Details: map[string]string{"limit": "client_auth_failure"},
	}
}

func TestIntegration_AnAuditEventIsStoredWithEveryFieldAndReadBack(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "audit.example.com", false)
	at := time.Now().UTC().Truncate(time.Microsecond)
	event := auditEventFor(tenant, model.ClientAuthenticationFailedEvent, at)

	require.NoError(t, s.AppendAuditEvent(ctx, event))

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, event.EventID, got[0].EventID)
	assert.Equal(t, event.Type, got[0].Type)
	assert.Equal(t, at, got[0].OccurredAt.UTC())
	assert.Equal(t, event.Actor, got[0].Actor)
	assert.Equal(t, event.Source, got[0].Source)
	assert.Equal(t, 2, got[0].AAL)
	assert.Equal(t, event.Changes, got[0].Changes)
	assert.Equal(t, event.Details, got[0].Details)
	assert.Equal(t, "audit.example.com", got[0].TenantDomain)
}

func TestIntegration_TheAuditTrailIsReadPerTenantAndFiltered(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	a := seedTenant(t, s, "a.audit.example.com", false)
	b := seedTenant(t, s, "b.audit.example.com", false)
	now := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(a, model.SignOnFailedEvent, now.Add(-2*time.Minute))))
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(a, model.AccountLockedEvent, now.Add(-time.Minute))))
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(b, model.SignOnFailedEvent, now)))

	all, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: a.id})
	require.NoError(t, err)
	require.Len(t, all, 2, "the events of another tenant are never returned")
	assert.Equal(t, model.AccountLockedEvent, all[0].Type, "newest first")

	locked, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: a.id, Type: model.AccountLockedEvent})
	require.NoError(t, err)
	assert.Len(t, locked, 1)

	older, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: a.id, Before: now.Add(-90 * time.Second)})
	require.NoError(t, err)
	require.Len(t, older, 1)
	assert.Equal(t, model.SignOnFailedEvent, older[0].Type)
}

func TestIntegration_TheAuditTrailCannotBeChangedOrDeleted(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "append.audit.example.com", false)
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.SignOnFailedEvent, time.Now().UTC())))

	_, err := s.pool.Exec(ctx, `UPDATE audit_event_log SET outcome = 'success'`)
	assert.ErrorContains(t, err, "append-only")
	_, err = s.pool.Exec(ctx, `DELETE FROM audit_event_log`)
	assert.ErrorContains(t, err, "append-only")

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	assert.Len(t, got, 1)
}

// The trail must outlive the tenant it is about, and must not stand in the way of deleting it.
func TestIntegration_DeletingATenantKeepsItsAuditTrail(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "gone.audit.example.com", false)
	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.SignOnFailedEvent, time.Now().UTC())))

	require.NoError(t, s.DeleteTenant(ctx, tenant.id), "the trail does not block the deletion")

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	require.Len(t, got, 1, "and the deletion does not take the trail with it")
	assert.Equal(t, "audit.example.com", got[0].TenantDomain, "the row still says what tenant it was about")

	require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.TenantDeletedEvent, time.Now().UTC())),
		"the last event, about the deletion itself, can still be written")
}

func TestIntegration_AnAuditEventIsPartOfTheTransactionOfTheChange(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "tx.audit.example.com", false)

	err := s.InTransaction(ctx, func(tx port.Storage) error {
		store, ok := tx.(port.AuditStore)
		require.True(t, ok)
		require.NoError(t, store.AppendAuditEvent(ctx, auditEventFor(tenant, model.TenantUpdatedEvent, time.Now().UTC())))
		return assert.AnError
	})

	require.ErrorIs(t, err, assert.AnError)
	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	assert.Empty(t, got, "an event about a change that was rolled back is not left behind")
}

// A rollup of answered calls is stored like any event, in the noisy class, and is read back with its count by the tenant it is
// about and by nobody else.
func TestIntegration_ARollupOfAnsweredCallsIsStoredInTheNoisyClassAndReadPerTenant(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	acme := seedTenant(t, s, "rollup-a.example.com", false)
	other := seedTenant(t, s, "rollup-b.example.com", false)
	at := time.Now().UTC().Truncate(time.Microsecond)
	rollup := port.AuditEvent{
		EventID: uuid.New(), TenantID: acme.id, TenantDomain: "rollup-a.example.com", Type: model.IntrospectTokenRollupEvent, OccurredAt: at,
		Outcome: model.AuditOutcomeSuccess, Severity: model.AuditSeverityInfo,
		Actor: port.AuditActor{Kind: model.AuditActorClient, ID: "api"}, ClientID: "api",
		Details: map[string]string{"count": "100", "active": "90", "inactive": "10", "window_seconds": "60", "node": "pod-a"},
	}

	require.NoError(t, s.AppendAuditEvent(ctx, rollup))

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: acme.id, Type: model.IntrospectTokenRollupEvent})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "100", got[0].Details["count"])
	assert.Equal(t, "pod-a", got[0].Details["node"])
	assert.Equal(t, model.AuditRetentionNoisy, got[0].Type.RetentionClass())

	elsewhere, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: other.id})
	require.NoError(t, err)
	assert.Empty(t, elsewhere, "another tenant never sees it")
}

// The report of what the trail lost is an ordinary standard event: it is stored in the trail of the tenant it names, and read back
// with its numbers, so an operator finds it where the rest of the server's events are.
func TestIntegration_AReportOfLostEventsIsStoredInTheTrailOfTheTenantItNames(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	admin := seedTenant(t, s, "stats-admin.example.com", false)
	at := time.Now().UTC().Truncate(time.Microsecond)
	report := port.AuditEvent{
		EventID: uuid.New(), TenantID: admin.id, TenantDomain: "stats-admin.example.com", Type: model.AuditPublisherStatsEvent, OccurredAt: at,
		Outcome: model.AuditOutcomeFailure, Severity: model.AuditSeverityWarning, Actor: port.AuditActor{Kind: model.AuditActorSystem, ID: "audit-publisher"},
		Details: map[string]string{"dropped": "12", "failed": "3", "folded": "0", "window_seconds": "300", "node": "pod-a"},
	}

	require.NoError(t, s.AppendAuditEvent(ctx, report))

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: admin.id, Type: model.AuditPublisherStatsEvent})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "12", got[0].Details["dropped"])
	assert.Equal(t, "pod-a", got[0].Details["node"])
	assert.Equal(t, model.AuditSeverityWarning, got[0].Severity)
	assert.Equal(t, model.AuditRetentionStandard, got[0].Type.RetentionClass())
}

// The strict admin changes write their event with the storage that InTransaction hands over. What that storage writes is undone
// with the change, and what the outer storage writes while the transaction is open is on another connection and stays. This is why a
// use case must use the storage of the transaction for an event that has to stand or fall with its change.
func TestIntegration_AnEventOfTheTransactionStandsOrFallsWithTheChangeAndOneOfTheOuterStorageDoesNot(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "strict.audit.example.com", false)

	_ = s.InTransaction(ctx, func(tx port.Storage) error {
		require.NoError(t, tx.(port.AuditStore).AppendAuditEvent(ctx, auditEventFor(tenant, model.TenantDeactivatedEvent, time.Now().UTC())))
		require.NoError(t, s.AppendAuditEvent(ctx, auditEventFor(tenant, model.TenantUpdatedEvent, time.Now().UTC())))
		return assert.AnError
	})

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, model.TenantUpdatedEvent, got[0].Type, "only the event of the outer storage is left: the one of the transaction was undone")

	require.NoError(t, s.InTransaction(ctx, func(tx port.Storage) error {
		return tx.(port.AuditStore).AppendAuditEvent(ctx, auditEventFor(tenant, model.TenantActivatedEvent, time.Now().UTC()))
	}))
	committed, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id, Type: model.TenantActivatedEvent})
	require.NoError(t, err)
	assert.Len(t, committed, 1, "and one of a transaction that commits is kept")
}

// Deleting a tenant removes its rows and keeps its trail. The event that says it is gone is written in the transaction of the delete:
// it is in the trail of the tenant that no longer exists, because the table has no foreign key to it.
func TestIntegration_TheEventThatSaysATenantIsGoneIsWrittenInTheTransactionOfTheDeleteAndOutlivesIt(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "goodbye.example.com", false)

	require.NoError(t, s.InTransaction(ctx, func(tx port.Storage) error {
		require.NoError(t, tx.(port.AdminStorage).DeleteTenant(ctx, tenant.id))
		return tx.(port.AuditStore).AppendAuditEvent(ctx, auditEventFor(tenant, model.TenantDeletedEvent, time.Now().UTC()))
	}))

	_, err := s.ResolveTenantByUUID(ctx, tenant.id)
	assert.ErrorIs(t, err, port.ErrTenantNotFound)
	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id, Type: model.TenantDeletedEvent})
	require.NoError(t, err)
	assert.Len(t, got, 1, "the trail of a tenant that is gone still says that it is gone")
}

// And when the event cannot be written the tenant is not deleted.
func TestIntegration_ATenantIsNotDeletedWhenItsEventCannotBeWrittenInTheSameTransaction(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tenant := seedTenant(t, s, "stays.example.com", false)

	err := s.InTransaction(ctx, func(tx port.Storage) error {
		require.NoError(t, tx.(port.AdminStorage).DeleteTenant(ctx, tenant.id))
		return assert.AnError // the event could not be written
	})

	require.ErrorIs(t, err, assert.AnError)
	kept, err := s.ResolveTenantByUUID(ctx, tenant.id)
	require.NoError(t, err)
	assert.Equal(t, tenant.id, kept.ID)
}
