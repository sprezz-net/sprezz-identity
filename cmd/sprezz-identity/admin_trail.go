package main

import (
	"context"

	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// adminTrail says which trail an event about the server itself is published in: the one of the administrative tenant. It is
// looked up when it is needed and not at start, because the tenant is created while the server starts, and a lookup that fails
// (the tenant is not there yet, the database is down) only means that the event is said at the next report.
func adminTrail(storage port.Storage, adminDomain string) func(ctx context.Context) (uuid.UUID, string, bool) {
	return func(ctx context.Context) (uuid.UUID, string, bool) {
		tenant, err := storage.ResolveTenantByDomain(ctx, adminDomain)
		if err != nil || tenant == nil {
			return uuid.Nil, "", false
		}
		return tenant.ID, tenant.Domain, true
	}
}
