package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// WithEvent gives the service the place where the events of the changes it makes are published. Without one nothing is.
func (s *AdminUserService) WithEvent(e port.Event) *AdminUserService {
	s.event = e
	return s
}

// authorize says who may change the users of a tenant: an actor that says who acts and belongs to that tenant. The users of a tenant
// are managed from its own console (for an operator of the platform that is the console of the tenant they signed in to), so an actor
// of another tenant is refused. It returns the tenant, which is the trail the events of the change go in.
func (s *AdminUserService) authorize(ctx context.Context, actor port.AdminActor, tenantID uuid.UUID) (*model.Tenant, error) {
	if err := actor.Validate(); err != nil {
		return nil, err
	}
	if actor.TenantID != tenantID {
		return nil, port.ErrForbidden
	}
	tenant, err := s.storage.ResolveTenantByUUID(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return tenant, nil
}

// userChange is the common part of the events of a change of a user: the trail, the actor and the user the change was done to. What
// the user is called is in the event, because the user may be gone when it is read; the email is not, except where it is the change.
func userChange(kind model.AuditEventType, tenant *model.Tenant, actor port.AdminActor, user model.UserProfile) adminChange {
	return adminChange{
		kind: kind, tenant: tenant, actor: actor,
		target: port.AuditTarget{Kind: "user", ID: user.ID.String()},
		details: map[string]string{
			"username":     user.PreferredUsername,
			"partition_id": strconv.FormatInt(user.PartitionID, 10),
		},
	}
}

// userChanges lists what a section changed, with the values an administrator sees. Only the attributes of the section are compared.
// A password is never among them: it is not an attribute of the profile, and the event of a reset says that it happened and nothing
// more.
func userChanges(section port.UserSection, before, after model.UserProfile) []model.AttributeChange {
	switch section {
	case port.UserSectionProfile:
		return changedAttributes(
			[3]string{"username", before.PreferredUsername, after.PreferredUsername},
			[3]string{"first_name", before.FirstName, after.FirstName},
			[3]string{"last_name", before.LastName, after.LastName},
			[3]string{"email", before.Email, after.Email},
		)
	case port.UserSectionStatus:
		return changedAttributes(
			[3]string{"email_verified", strconv.FormatBool(before.EmailVerified), strconv.FormatBool(after.EmailVerified)},
			[3]string{"blocked", strconv.FormatBool(before.Blocked), strconv.FormatBool(after.Blocked)},
			[3]string{"lifecycle_state", string(before.LifecycleState), string(after.LifecycleState)},
		)
	}
	return nil
}

// accessLossReason is why a user can no longer sign in, as a code for the event: the reason of the gate that now refuses them.
func accessLossReason(after model.UserProfile) string {
	_, err := after.IsLoginAllowed()
	switch {
	case errors.Is(err, model.ErrAccountBlocked):
		return "blocked"
	case errors.Is(err, model.ErrAccountDeactivated):
		return "deactivated"
	case errors.Is(err, model.ErrAccountApprovalPending):
		return "approval_pending"
	default:
		return "not_activated"
	}
}

// inOneTransaction runs the write of a change and the writing of its event as one unit, and gives the event to the publisher once it
// has committed. write is given the storage of the transaction. The change is refused when the event cannot be kept, and the event
// is not left behind when the change fails.
func (s *AdminUserService) inOneTransaction(ctx context.Context, change adminChange, write func(tx port.Storage, txAdmin port.AdminStorage) error) error {
	var stored []port.AuditEvent
	err := s.storage.InTransaction(ctx, func(tx port.Storage) error {
		txAdmin, ok := tx.(port.AdminStorage)
		if !ok {
			return fmt.Errorf("admin_user_service: storage repository context type assertion failure")
		}
		if err := write(tx, txAdmin); err != nil {
			return err
		}
		event, err := appendAdminChange(ctx, tx, change)
		if err != nil {
			return err
		}
		stored = []port.AuditEvent{event}
		return nil
	})
	if err != nil {
		return err
	}
	logAdminChange(ctx, s.event, stored...)
	return nil
}
