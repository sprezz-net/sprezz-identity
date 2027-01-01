package service

import (
	"context"
	"errors"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// UnlockUser clears the failed-password counters and the temporary lockout. The event says who unlocked whom: a lockout is what
// an attacker causes on purpose, and an administrator ending it is worth a record.
func (s *AdminUserService) UnlockUser(ctx context.Context, cmd port.UnlockUserCommand) error {
	tenant, err := s.authorize(ctx, cmd.Actor, cmd.TenantID)
	if err != nil {
		return err
	}
	user, err := s.storage.GetUserProfileByID(ctx, cmd.TenantID, cmd.PartitionID, cmd.ID)
	if err != nil {
		return err
	}
	providers, err := s.storage.GetIdentityProviders(ctx, cmd.TenantID)
	if err != nil {
		return fmt.Errorf("admin_user_service: failed reading providers: %w", err)
	}
	local := localProviderOf(providers, cmd.PartitionID)
	if local == nil {
		return nil
	}
	if err := s.storage.ResetPasswordCounters(ctx, cmd.TenantID, cmd.PartitionID, cmd.ID, local.ID); err != nil {
		return fmt.Errorf("admin_user_service: failed unlocking user: %w", err)
	}
	publishAdminChange(ctx, s.event, userChange(model.AccountUnlockedEvent, tenant, cmd.Actor, *user))
	return nil
}

// UnlinkIdentity removes one sign-in method. The last remaining method can never be removed. What the user was granted by signing
// in through it (the refresh tokens and the codes that were not exchanged) goes with it, in the same transaction, as it does when
// the user removes a link themselves, and the event is written in that transaction too: a link an administrator removed is a way
// in that was closed, and it is not closed without the record.
func (s *AdminUserService) UnlinkIdentity(ctx context.Context, cmd port.UnlinkIdentityCommand) error {
	tenant, err := s.authorize(ctx, cmd.Actor, cmd.TenantID)
	if err != nil {
		return err
	}
	user, err := s.storage.GetUserProfileByID(ctx, cmd.TenantID, cmd.PartitionID, cmd.UserID)
	if err != nil {
		return err
	}
	identities, err := s.storage.GetUserIdentitiesByProfileID(ctx, cmd.TenantID, cmd.PartitionID, cmd.UserID)
	if err != nil {
		return fmt.Errorf("admin_user_service: failed reading sign-in methods: %w", err)
	}

	linked := false
	for _, ident := range identities {
		linked = linked || ident.IdentityProviderID == cmd.IdentityProviderID
	}
	if !linked {
		return port.ErrIdentityNotFound
	}
	if len(identities) <= 1 {
		return port.ErrLastSignInMethod
	}
	change := userChange(model.UnlinkIdentityEvent, tenant, cmd.Actor, *user)
	change.details["provider_id"] = cmd.IdentityProviderID.String()
	return s.inOneTransaction(ctx, change, func(tx port.Storage, txAdmin port.AdminStorage) error {
		if err := txAdmin.DecoupleIdentity(ctx, cmd.UserID, cmd.IdentityProviderID); err != nil {
			return fmt.Errorf("admin_user_service: failed removing sign-in method: %w", err)
		}
		if err := tx.RevokeProviderGrants(ctx, cmd.TenantID, cmd.UserID.String(), cmd.IdentityProviderID); err != nil {
			return fmt.Errorf("admin_user_service: failed revoking the grants of the provider: %w", err)
		}
		return nil
	})
}

// DeleteUser removes a user after the typed username matches. An administrator can never delete their own
// account or the last administrator who can sign in. The user, everything they hold (sessions, refresh tokens, codes) and the
// record of it are one transaction: a user is not deleted without the record, and nothing they held outlives them.
func (s *AdminUserService) DeleteUser(ctx context.Context, cmd port.DeleteUserCommand) error {
	tenant, err := s.authorize(ctx, cmd.Actor, cmd.TenantID)
	if err != nil {
		return err
	}
	user, err := s.storage.GetUserProfileByID(ctx, cmd.TenantID, cmd.PartitionID, cmd.ID)
	if err != nil {
		return err
	}
	if cmd.Confirmation != user.PreferredUsername {
		verr := port.NewValidationError()
		verr.Add("confirmation", "type the username exactly to confirm deletion")
		return verr
	}
	if cmd.Actor.IsUser(user.ID) {
		return port.ErrOwnAccount
	}
	if err := s.guardLosingAccess(ctx, user, nil, cmd.Actor); err != nil {
		return err
	}
	change := userChange(model.AdminUserDeletedEvent, tenant, cmd.Actor, *user)
	change.severity = model.AuditSeverityWarning
	err = s.inOneTransaction(ctx, change, func(tx port.Storage, txAdmin port.AdminStorage) error {
		if err := tx.RevokeUserAccess(ctx, cmd.TenantID, cmd.ID); err != nil {
			return fmt.Errorf("admin_user_service: failed ending the access of the user: %w", err)
		}
		if err := txAdmin.DeleteUserProfile(ctx, cmd.TenantID, cmd.PartitionID, cmd.ID); err != nil {
			if errors.Is(err, port.ErrUserProfileNotFound) {
				return err
			}
			return fmt.Errorf("admin_user_service: failed deleting user: %w", err)
		}
		return nil
	})
	return err
}
