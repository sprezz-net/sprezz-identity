package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditEvent(tenant uuid.UUID, kind model.AuditEventType, at time.Time) port.AuditEvent {
	return port.AuditEvent{
		EventID: uuid.New(), TenantID: tenant, Type: kind, OccurredAt: at, Outcome: model.AuditOutcomeSuccess,
		Details: map[string]string{"k": "v"}, Changes: []model.AttributeChange{{Attribute: "name", Old: "a", New: "b"}},
	}
}

// The store keeps the events of a tenant, newest first, and another tenant never reads them.
func TestAudit_TheEventsAreReadPerTenantNewestFirst(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	acme, other := uuid.New(), uuid.New()
	now := time.Now().UTC()
	require.NoError(t, s.AppendAuditEvent(ctx, auditEvent(acme, model.TenantUpdatedEvent, now.Add(-time.Hour))))
	require.NoError(t, s.AppendAuditEvent(ctx, auditEvent(acme, model.TenantDeactivatedEvent, now)))
	require.NoError(t, s.AppendAuditEvent(ctx, auditEvent(other, model.TenantUpdatedEvent, now)))

	got, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: acme})

	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, model.TenantDeactivatedEvent, got[0].Type)
	narrowed, err := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: acme, Type: model.TenantUpdatedEvent})
	require.NoError(t, err)
	assert.Len(t, narrowed, 1)
}

// An event written in a transaction stands or falls with it, as it does in the database.
func TestAudit_AnEventOfATransactionThatIsRolledBackIsNotLeftBehind(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenant := uuid.New()

	err := s.InTransaction(ctx, func(tx port.Storage) error {
		require.NoError(t, tx.(port.AuditStore).AppendAuditEvent(ctx, auditEvent(tenant, model.TenantDeletedEvent, time.Now().UTC())))
		return errors.New("the change failed")
	})
	require.Error(t, err)

	got, _ := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant})
	assert.Empty(t, got)

	require.NoError(t, s.InTransaction(ctx, func(tx port.Storage) error {
		return tx.(port.AuditStore).AppendAuditEvent(ctx, auditEvent(tenant, model.TenantDeletedEvent, time.Now().UTC()))
	}))
	kept, _ := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant})
	assert.Len(t, kept, 1)
}

// The same event written twice is one event, so a retry cannot double it.
func TestAudit_TheSameEventWrittenTwiceIsOneEvent(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	event := auditEvent(uuid.New(), model.TenantUpdatedEvent, time.Now().UTC())

	require.NoError(t, s.AppendAuditEvent(ctx, event))
	require.NoError(t, s.AppendAuditEvent(ctx, event))

	got, _ := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: event.TenantID})
	assert.Len(t, got, 1)
}

// What is read back is a copy: changing it does not change the trail.
func TestAudit_WhatIsReadIsACopy(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	event := auditEvent(uuid.New(), model.TenantUpdatedEvent, time.Now().UTC())
	require.NoError(t, s.AppendAuditEvent(ctx, event))

	got, _ := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: event.TenantID})
	got[0].Details["k"] = "tampered"

	again, _ := s.ListAuditEvents(ctx, port.AuditQuery{TenantID: event.TenantID})
	assert.Equal(t, "v", again[0].Details["k"])
}
