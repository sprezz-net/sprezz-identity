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

// tenantEventWorld is the console world with the services that manage tenants, publishing to a recording sink, on the real
// in-memory store: what a transaction writes to the trail is read back from the store.
type tenantEventWorld struct {
	*consoleWorld
	manage *AdminTenantService
	sink   *recordingEvent
	acme   *model.Tenant
	system port.AdminActor
}

func newTenantEventWorld(t *testing.T) *tenantEventWorld {
	t.Helper()
	w := newConsoleWorld(t)
	sink := &recordingEvent{}
	w.svc.WithEvent(sink)
	e := &tenantEventWorld{consoleWorld: w, sink: sink}
	e.manage = NewAdminTenantService(w.storage, w.storage, w.clock, w.svc).WithEvent(sink)
	e.system = port.UserActor(w.admin.ID, uuid.New(), "local")
	e.acme = w.createTenant(t, "acme.example.com")
	return e
}

// trail is what the store holds for a tenant: the events that were written in a transaction.
func (w *tenantEventWorld) trail(t *testing.T, tenant uuid.UUID, kind model.AuditEventType) []port.AuditEvent {
	t.Helper()
	got, err := w.storage.ListAuditEvents(context.Background(), port.AuditQuery{TenantID: tenant, Type: kind})
	require.NoError(t, err)
	return got
}

func (w *tenantEventWorld) patch(cmd port.PatchTenantCommand) error {
	return w.manage.PatchTenant(context.Background(), cmd)
}

// A tenant that is created from the console of the system tenant has two records: the first entry of its own trail says who made
// it, and the system tenant keeps its own record of having made it.
func TestTenantEvents_ACreatedTenantIsInItsOwnTrailAndInTheOneOfTheSystemTenant(t *testing.T) {
	w := newTenantEventWorld(t)

	created, err := w.manage.CreateTenant(context.Background(), port.CreateTenantFromConsoleCommand{Actor: w.system, Name: "Globex", Domain: "globex.example.com"})

	require.NoError(t, err)
	events := w.sink.ofTypeIn(model.TenantCreatedEvent)
	require.Len(t, events, 2)
	byTenant := map[uuid.UUID]port.AuditEvent{}
	for _, e := range events {
		byTenant[e.TenantID] = e
	}
	own := byTenant[created.ID]
	assert.Equal(t, w.system.ID, own.Actor.ID)
	assert.Equal(t, "globex.example.com", own.TenantDomain)
	assert.Equal(t, created.ID.String(), own.Target.ID)
	assert.Equal(t, w.system.TenantID.String(), own.Details["actor_tenant"], "the tenant can tell that the platform made it")
	assert.Equal(t, "Globex", own.Details["tenant_name"])
	assert.Equal(t, created.ID.String(), byTenant[w.admin.ID].Target.ID, "the system tenant's record names the tenant it made")
}

// An administrator of the tenant itself changes its name: one event, in its own trail, with the attribute that changed.
func TestTenantEvents_ATenantThatChangesItselfHasOneEventAndNoActorTenant(t *testing.T) {
	w := newTenantEventWorld(t)
	own := port.UserActor(w.acme.ID, uuid.New(), "local")

	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: own, Section: port.TenantSectionGeneral, Name: "Acme Corp", Domain: w.acme.Domain}))

	events := w.sink.ofTypeIn(model.TenantUpdatedEvent)
	require.Len(t, events, 1)
	assert.Equal(t, w.acme.ID, events[0].TenantID)
	assert.Equal(t, own.ID, events[0].Actor.ID)
	assert.Equal(t, []model.AttributeChange{{Attribute: "name", Old: w.acme.Name, New: "Acme Corp"}}, events[0].Changes)
	assert.NotContains(t, events[0].Details, "actor_tenant")
	assert.Equal(t, "local", events[0].Details["via"])
}

// Nothing changed, nothing to record.
func TestTenantEvents_ASaveThatChangesNothingIsNotAnEvent(t *testing.T) {
	w := newTenantEventWorld(t)

	require.NoError(t, w.patch(port.PatchTenantCommand{
		TenantID: w.acme.ID, Actor: port.UserActor(w.acme.ID, uuid.New(), "local"), Section: port.TenantSectionGeneral, Name: w.acme.Name, Domain: w.acme.Domain,
	}))

	assert.Empty(t, w.sink.types())
}

// A new domain takes over where people sign in, so it is recorded in the transaction of the change, with its own event, in the trail
// of the tenant and in the one of the platform that made it. The old and the new domain are in the event.
func TestTenantEvents_ANewDomainIsRecordedInTheTransactionInBothTrails(t *testing.T) {
	w := newTenantEventWorld(t)

	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionGeneral, Name: w.acme.Name, Domain: "acme.example.net"}))

	own := w.trail(t, w.acme.ID, model.TenantDomainChangedEvent)
	require.Len(t, own, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "domain", Old: "acme.example.com", New: "acme.example.net"}}, own[0].Changes)
	assert.Equal(t, w.system.ID, own[0].Actor.ID)
	assert.Len(t, w.trail(t, w.admin.ID, model.TenantDomainChangedEvent), 1, "the system tenant keeps its record too")
	assert.Len(t, w.sink.ofTypeIn(model.TenantDomainChangedEvent), 2, "and the log has both, once")
	assert.True(t, w.sink.ofTypeIn(model.TenantDomainChangedEvent)[0].Persisted)
}
