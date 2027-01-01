package service_test

import (
	"context"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/google/uuid"
)

// actorOf is an administrator of the tenant, as the console makes one from its session.
func actorOf(tenantID uuid.UUID) port.AdminActor {
	return port.UserActor(tenantID, uuid.MustParse("00000000-0000-0000-0000-00000000ad01"), "local")
}

// newAppService is the application service over the given storage, with its events going to the returned recorder. A storage that is
// a mock is given what every change of the service asks of it: the tenant of the command, which is active, and a transaction that
// runs its function over the same mocks and keeps what it writes to the audit store in the recorder, dropped when the function fails.
func newAppService(s port.Storage, a port.AdminStorage, clock port.Clock, crypto port.Crypto) (*service.ApplicationService, *tenantEvents) {
	events := &tenantEvents{}
	if storage, ok := s.(*portmock.StorageMock); ok {
		if admin, ok := a.(*portmock.AdminStorageMock); ok {
			storage.ResolveTenantByUUIDMock.Optional().Set(func(_ context.Context, id uuid.UUID) (*model.Tenant, error) {
				return &model.Tenant{ID: id, Domain: "apps.example.com", IsActive: true}, nil
			})
			storage.InTransactionMock.Optional().Set(func(_ context.Context, fn func(port.Storage) error) error {
				before := len(events.stored)
				if err := fn(txRepo{storage, admin, events}); err != nil {
					events.stored = events.stored[:before]
					return err
				}
				return nil
			})
		}
	}
	return service.NewApplicationService(s, a, clock, crypto).WithEvent(events), events
}

// newAppServiceOnly is newAppService for a fixture that does not read the events.
func newAppServiceOnly(s port.Storage, a port.AdminStorage, clock port.Clock, crypto port.Crypto) *service.ApplicationService {
	svc, _ := newAppService(s, a, clock, crypto)
	return svc
}

// newAppServiceWithEvents is newAppService for a fixture that keeps the events, to look at them.
func newAppServiceWithEvents(s port.Storage, a port.AdminStorage, clock port.Clock, crypto port.Crypto) (*service.ApplicationService, *tenantEvents) {
	return newAppService(s, a, clock, crypto)
}
