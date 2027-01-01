package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Deleting a tenant is recorded in the transaction of the delete, as a warning, in the trail of the tenant that is gone (which
// outlives it) and in the one of the tenant that deleted it. The event names who did it and what the tenant was.
func TestTenantEvents_ADeletedTenantIsRecordedInItsOwnTrailAndInTheOneThatDeletedIt(t *testing.T) {
	w := newTenantEventWorld(t)

	require.NoError(t, w.manage.DeleteTenant(context.Background(), port.DeleteTenantCommand{TenantID: w.acme.ID, Confirmation: w.acme.Domain, Actor: w.system}))

	gone := w.trail(t, w.acme.ID, model.TenantDeletedEvent)
	require.Len(t, gone, 1, "the trail of a deleted tenant is kept and says it is gone")
	assert.Equal(t, model.AuditSeverityWarning, gone[0].Severity)
	assert.Equal(t, w.system.ID, gone[0].Actor.ID)
	assert.Equal(t, "acme.example.com", gone[0].Details["tenant_domain"])
	assert.Equal(t, w.acme.ID.String(), gone[0].Target.ID)
	assert.Len(t, w.trail(t, w.admin.ID, model.TenantDeletedEvent), 1)
	_, err := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	assert.ErrorIs(t, err, port.ErrTenantNotFound)
	assert.Len(t, w.sink.ofTypeIn(model.TenantDeletedEvent), 2, "and the log has both")
}

// A tenant is not deleted without the record that says who deleted it.
func TestTenantEvents_ATenantIsNotDeletedWhenTheTrailIsDown(t *testing.T) {
	w := newTenantEventWorld(t)
	w.svc.storage = auditRefusingStorage{w.storage}

	err := w.svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{TenantID: w.acme.ID, Confirmation: w.acme.Domain, Actor: w.system})

	require.ErrorIs(t, err, errTrailDown)
	_, found := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	assert.NoError(t, found, "the tenant is still there")
	_, group := w.consoleGroup(t, w.acme)
	assert.NoError(t, group, "and so is its console group: the whole delete was undone")
}

// The delete is refused for a command that says nobody did it, before anything is touched.
func TestTenantEvents_ADeleteWithoutAnActorIsRefused(t *testing.T) {
	w := newTenantEventWorld(t)

	err := w.svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{TenantID: w.acme.ID, Confirmation: w.acme.Domain})

	assert.ErrorIs(t, err, port.ErrActorRequired)
	_, found := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	assert.NoError(t, found)
}

// Every change of a tenant is refused for a command that does not say who acts, whichever way it comes in.
func TestTenantEvents_EveryChangeWithoutAnActorIsRefused(t *testing.T) {
	w := newTenantEventWorld(t)
	ctx := context.Background()

	assert.ErrorIs(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Section: port.TenantSectionGeneral, Name: "X", Domain: w.acme.Domain}), port.ErrActorRequired)
	_, err := w.manage.CreateTenant(ctx, port.CreateTenantFromConsoleCommand{Name: "New", Domain: "new.example.com"})
	assert.ErrorIs(t, err, port.ErrActorRequired)
	assert.ErrorIs(t, w.manage.DeleteTenant(ctx, port.DeleteTenantCommand{TenantID: w.acme.ID, Confirmation: w.acme.Domain}), port.ErrActorRequired)
	assert.Empty(t, w.sink.types())
}

// A refused change is not an event: a tenant that may not do it has done nothing.
func TestTenantEvents_AChangeThatIsRefusedIsNotRecorded(t *testing.T) {
	w := newTenantEventWorld(t)
	other := w.createTenant(t, "globex.example.com")
	w.sink.reset()

	err := w.patch(port.PatchTenantCommand{TenantID: other.ID, Actor: port.UserActor(w.acme.ID, uuid.New(), "local"), Section: port.TenantSectionGeneral, Name: "Hijacked", Domain: other.Domain})

	require.ErrorIs(t, err, port.ErrForbidden)
	assert.Empty(t, w.sink.types())
	assert.Empty(t, w.trail(t, other.ID, model.TenantUpdatedEvent))
}

// Closing registration is recorded as a change of the tenant, with the attribute and its old and new value.
func TestTenantEvents_ClosingRegistrationIsRecordedWithTheOldAndNewValue(t *testing.T) {
	w := newTenantEventWorld(t)
	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionSignup, AllowSignup: true}))
	w.sink.reset()

	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionSignup, AllowSignup: false}))

	events := w.sink.ofTypeIn(model.TenantUpdatedEvent)
	require.NotEmpty(t, events)
	assert.Equal(t, []model.AttributeChange{{Attribute: "allow_signup", Old: "true", New: "false"}}, events[0].Changes)
}
