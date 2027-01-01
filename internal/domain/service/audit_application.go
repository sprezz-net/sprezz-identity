package service

import (
	"context"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// WithEvent gives the service the place where the events of the changes it makes are published. Without one nothing is.
func (s *ApplicationService) WithEvent(e port.Event) *ApplicationService {
	s.event = e
	return s
}

// authorizeTenantActor says who may change what belongs to a tenant: an actor that says who acts and belongs to that tenant. The
// applications, profiles and groups of a tenant are managed from its own console, so an actor of another tenant is refused. It
// returns the tenant, which is the trail the events of the change go in.
func authorizeTenantActor(ctx context.Context, storage port.Storage, actor port.AdminActor, tenantID uuid.UUID) (*model.Tenant, error) {
	if err := actor.Validate(); err != nil {
		return nil, err
	}
	if actor.TenantID != tenantID {
		return nil, port.ErrForbidden
	}
	return storage.ResolveTenantByUUID(ctx, tenantID)
}

// inAdminTransaction runs the write of a change and the writing of its event as one unit, and gives the event to the publisher once
// it has committed. write is given the storage of the transaction. The change is refused when the event cannot be kept, and the
// event is not left behind when the change fails.
func inAdminTransaction(ctx context.Context, storage port.Storage, sink port.Event, change adminChange, write func(tx port.Storage, txAdmin port.AdminStorage) error) error {
	var stored port.AuditEvent
	err := storage.InTransaction(ctx, func(tx port.Storage) error {
		txAdmin, ok := tx.(port.AdminStorage)
		if !ok {
			return fmt.Errorf("storage repository context type assertion failure")
		}
		if err := write(tx, txAdmin); err != nil {
			return err
		}
		event, err := appendAdminChange(ctx, tx, change)
		stored = event
		return err
	})
	if err != nil {
		return err
	}
	logAdminChange(ctx, sink, stored)
	return nil
}

// record saves a change and records it. A strict change is written in one transaction with its event (see inAdminTransaction); the
// others are saved first and published after. write is given the storage to write to, the plain one or the one of the transaction.
func (s *ApplicationService) record(ctx context.Context, change adminChange, strict bool, write func(port.Storage, port.AdminStorage) error) error {
	if strict {
		return inAdminTransaction(ctx, s.storage, s.event, change, write)
	}
	if err := write(s.storage, s.adminStorage); err != nil {
		return err
	}
	publishAdminChange(ctx, s.event, change)
	return nil
}

// recordUpdate is record for an update: a save that changes nothing an administrator could see is saved and not recorded.
func (s *ApplicationService) recordUpdate(ctx context.Context, change adminChange, strict bool, write func(port.Storage, port.AdminStorage) error) error {
	if len(change.changes) == 0 {
		return write(s.storage, s.adminStorage)
	}
	return s.record(ctx, change, strict, write)
}

// touches reports whether any of the changes is of one of the attributes named.
func touches(changes []model.AttributeChange, attributes ...string) bool {
	for _, c := range changes {
		for _, a := range attributes {
			if c.Attribute == a {
				return true
			}
		}
	}
	return false
}
