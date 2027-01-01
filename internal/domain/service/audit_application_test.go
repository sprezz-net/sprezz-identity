package service_test

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// containsNone fails for every field of the event that holds the text: the secret of a client is in no field of any event.
func containsNone(t *testing.T, e port.AuditEvent, secret string) {
	t.Helper()
	assert.NotContains(t, e.Reason, secret)
	for k, v := range e.Details {
		assert.NotContains(t, v, secret, "detail %s", k)
	}
	for _, c := range e.Changes {
		assert.NotContains(t, c.Old+c.New, secret, "change %s", c.Attribute)
	}
}

func (w *appEvents) rotate() error {
	return w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{
		Actor: w.actor, TenantID: w.tenant.ID, ClientID: "billing",
		OnDelivery: func(secret string) error { w.delivery = append(w.delivery, secret); return nil },
	})
}

// An application that is created is recorded in the transaction that creates it, before its secret is shown, and the event says there
// is a secret and never what it is.
func TestApplicationEvents_ACreatedApplicationIsRecordedAndItsSecretIsNot(t *testing.T) {
	w := newAppEvents(t)

	w.create(t, "billing", w.profile)

	require.Len(t, w.delivery, 1)
	stored := w.trailOf(t, model.ApplicationCreatedEvent)
	require.Len(t, stored, 1, "written in the transaction of the change")
	assert.Equal(t, w.actor.ID, stored[0].Actor.ID)
	assert.Equal(t, "billing", stored[0].Target.ID)
	assert.Equal(t, "true", stored[0].Details["confidential"], "that the client has a secret, and not what it is")
	containsNone(t, stored[0], w.delivery[0])
	containsNone(t, stored[0], "hash:"+w.delivery[0])
	published := w.events.ofType(model.ApplicationCreatedEvent)
	require.Len(t, published, 1)
	assert.True(t, published[0].Persisted, "and the log has it, marked as stored")
}

// An application whose record cannot be kept is not created, and is not shown a secret as if it were.
func TestApplicationEvents_AnApplicationIsNotCreatedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newAppEvents(t)
	w.failAudit()

	_, err := w.svc.CreateApplication(context.Background(), port.CreateApplicationCommand{
		Actor: w.actor, TenantID: w.tenant.ID, ClientID: "billing", ApplicationName: "Billing", ProfileID: w.profile.ID, GroupID: w.group.ID,
		OnDelivery: func(secret string) error { w.delivery = append(w.delivery, secret); return nil },
	})

	require.ErrorIs(t, err, errAuditTrailDown)
	assert.Empty(t, w.delivery, "no secret was shown for an application that does not exist")
	_, _, _, getErr := w.storage.GetApplicationByClientID(context.Background(), w.tenant.ID, "billing")
	assert.Error(t, getErr, "and the application is not there")
	assert.Empty(t, w.events.published)
}

// A secret that is rotated is recorded as a warning in the same transaction, and neither the new nor the old secret is in a field.
func TestApplicationEvents_ARotatedSecretIsRecordedAndNeverShown(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)

	require.NoError(t, w.rotate())

	require.Len(t, w.delivery, 2)
	stored := w.trailOf(t, model.ApplicationSecretRotatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, model.AuditSeverityWarning, stored[0].Severity)
	assert.Equal(t, "billing", stored[0].Target.ID)
	containsNone(t, stored[0], w.delivery[1])
	containsNone(t, stored[0], w.delivery[0])
}

// A secret that was rotated without a record is a credential nobody can account for: when the record fails, the old secret stays.
func TestApplicationEvents_ASecretIsNotRotatedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)
	before := w.storedApp(t, "billing").ClientSecretHash
	w.failAudit()

	err := w.rotate()

	require.ErrorIs(t, err, errAuditTrailDown)
	assert.Len(t, w.delivery, 1, "no new secret was shown")
	assert.Equal(t, before, w.storedApp(t, "billing").ClientSecretHash, "and the old one still works")
}

// A deleted application is recorded as a warning with what it was called, because it cannot be looked at again.
func TestApplicationEvents_ADeletedApplicationIsRecordedWithItsName(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)

	require.NoError(t, w.svc.DeleteApplication(context.Background(), port.DeleteApplicationCommand{Actor: w.actor, TenantID: w.tenant.ID, ClientID: "billing"}))

	stored := w.trailOf(t, model.ApplicationDeletedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, model.AuditSeverityWarning, stored[0].Severity)
	assert.Equal(t, "App billing", stored[0].Details["name"])
}

func TestApplicationEvents_AnApplicationIsNotDeletedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)
	w.failAudit()

	err := w.svc.DeleteApplication(context.Background(), port.DeleteApplicationCommand{Actor: w.actor, TenantID: w.tenant.ID, ClientID: "billing"})

	require.ErrorIs(t, err, errAuditTrailDown)
	assert.NotNil(t, w.storedApp(t, "billing"), "it is still there")
}
