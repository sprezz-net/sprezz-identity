package service

import (
	"context"
	"log/slog"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// tenantTrails is the trail(s) an event about a change of a tenant goes in. A tenant is changed by its own administrators, and by
// the platform from the console of the system tenant. In the second case two tenants have a stake in the record: the tenant that
// was changed must see what was done to it (a domain change or a deactivation is something its administrators have to be able to
// find), and the tenant that acted keeps its own record of what it did.
//
// actorTenant is nil when the actor belongs to the tenant that was changed, and then there is one event.
func tenantTrails(changed *model.Tenant, actorTenant *model.Tenant) []*model.Tenant {
	trails := []*model.Tenant{changed}
	if actorTenant != nil && changed != nil && actorTenant.ID != changed.ID {
		trails = append(trails, actorTenant)
	}
	return trails
}

// appendTenantChange writes the event of a change of a tenant, in the transaction of the change, once in each trail that has a
// stake in it. It returns the events as stored, for logAdminChange to give the publisher after the commit. actorTenant is the
// tenant the actor belongs to, or nil when it is the one that was changed.
func appendTenantChange(ctx context.Context, txRepo port.Storage, change adminChange, actorTenant *model.Tenant) ([]port.AuditEvent, error) {
	var stored []port.AuditEvent
	for _, trail := range tenantTrails(change.tenant, actorTenant) {
		inTrail := change
		inTrail.tenant = trail
		event, err := appendAdminChange(ctx, txRepo, inTrail)
		if err != nil {
			return nil, err
		}
		stored = append(stored, event)
	}
	return stored, nil
}

// publishTenantChange publishes the event of a change of a tenant after it was made, once in each trail that has a stake in it.
func publishTenantChange(ctx context.Context, sink port.Event, change adminChange, actorTenant *model.Tenant) {
	for _, trail := range tenantTrails(change.tenant, actorTenant) {
		inTrail := change
		inTrail.tenant = trail
		publishAdminChange(ctx, sink, inTrail)
	}
}

// actorTenant is the tenant the actor belongs to, when it is not the tenant that was changed; the caller passes what it has
// already loaded. It is nil when the tenant cannot be read: the event is then only in the trail of the tenant that was changed,
// which is the one that matters, and the failure is logged and not returned, because the change has been made.
func (s *TenantService) actorTenant(ctx context.Context, actor port.AdminActor) *model.Tenant {
	return loadActorTenant(ctx, s.storage, actor.TenantID)
}

// loadActorTenant reads the tenant of an actor.
func loadActorTenant(ctx context.Context, storage port.Storage, id uuid.UUID) *model.Tenant {
	if id == uuid.Nil {
		return nil
	}
	tenant, err := storage.ResolveTenantByUUID(ctx, id)
	if err != nil {
		slog.Warn("audit: the tenant of the actor could not be read, so the event is only in the trail of the tenant that was changed",
			"actor_tenant", id, "err", err)
		return nil
	}
	return tenant
}

// tenantDescribes is what the events of a tenant say about it, besides the tenant they are in: what to call it.
func tenantDescribes(t *model.Tenant) map[string]string {
	return map[string]string{"tenant_name": t.Name, "tenant_domain": t.Domain}
}
