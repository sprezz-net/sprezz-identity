package service

import (
	"context"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// PatchUser saves one section. The stored user is re-read and only the submitted section is overlaid, so a save
// from one card can never overwrite what another card shows. The user is always loaded by ID, so a save can only
// change the user it names.
//
// What is recorded, and how:
//   - a password reset, and any change of status (blocked, unblocked, approved, deactivated, email verified) are what an attacker with
//     access would do to take over or lock out an account, so each is saved and recorded in one transaction. A change that takes
//     access away ends what the user holds in the same transaction (their sessions, refresh tokens and unexchanged codes), so a user
//     who is recorded as blocked has nothing left that works;
//   - a new email address is the same kind of change (a verified email is how an account is found and linked), so it is strict too;
//   - the other changes of the profile are recorded right after they are saved.
func (s *AdminUserService) PatchUser(ctx context.Context, cmd port.PatchUserCommand) error {
	tenant, err := s.authorize(ctx, cmd.Actor, cmd.TenantID)
	if err != nil {
		return err
	}
	user, err := s.storage.GetUserProfileByID(ctx, cmd.TenantID, cmd.PartitionID, cmd.ID)
	if err != nil {
		return err
	}
	if cmd.Section == port.UserSectionPassword {
		return s.resetPassword(ctx, tenant, user, cmd)
	}

	updated := *user
	var verr *port.ValidationError
	switch cmd.Section {
	case port.UserSectionProfile:
		verr = overlayUserProfile(&updated, cmd)
	case port.UserSectionStatus:
		overlayUserStatus(&updated, cmd)
		verr = validateUserStatus(updated)
	default:
		verr = port.NewValidationError()
		verr.Add("section", "unknown user section")
	}
	if verr.HasErrors() {
		return verr
	}
	if cmd.Section == port.UserSectionStatus {
		if err := s.guardLosingAccess(ctx, user, &updated, cmd.Actor); err != nil {
			return err
		}
	}
	return s.saveSection(ctx, tenant, cmd, *user, updated)
}

// userChangeKind is the event of a change of a user: what it did to their access decides it.
func userChangeKind(section port.UserSection, before, after model.UserProfile) model.AuditEventType {
	if section == port.UserSectionStatus {
		was, _ := before.IsLoginAllowed()
		now, _ := after.IsLoginAllowed()
		switch {
		case was && !now:
			return model.AdminUserBlockedEvent
		case !was && now:
			return model.AdminUserUnblockedEvent
		}
	}
	return model.AdminUserUpdatedEvent
}

// saveSection saves the user as a section changed it and records the change (see PatchUser for which are in the transaction).
func (s *AdminUserService) saveSection(ctx context.Context, tenant *model.Tenant, cmd port.PatchUserCommand, before, after model.UserProfile) error {
	change := userChange(userChangeKind(cmd.Section, before, after), tenant, cmd.Actor, after)
	change.changes = userChanges(cmd.Section, before, after)
	change.details["section"] = string(cmd.Section)
	if len(change.changes) == 0 {
		return s.saveUser(ctx, after) // nothing an administrator could see changed: nothing to record
	}
	if was, _ := before.IsLoginAllowed(); was {
		if now, _ := after.IsLoginAllowed(); !now {
			change.reason = accessLossReason(after)
			change.severity = model.AuditSeverityWarning
		}
	}
	strict := cmd.Section == port.UserSectionStatus || before.Email != after.Email
	if !strict {
		if err := s.saveUser(ctx, after); err != nil {
			return err
		}
		publishAdminChange(ctx, s.event, change)
		return nil
	}
	after.UpdatedAt = s.clock.Now()
	if err := s.checkUnique(ctx, after); err != nil {
		return err
	}
	loses := change.kind == model.AdminUserBlockedEvent
	return s.inOneTransaction(ctx, change, func(tx port.Storage, txAdmin port.AdminStorage) error {
		if err := txAdmin.UpdateUserProfile(ctx, after.TenantID, after.PartitionID, after); err != nil {
			return fmt.Errorf("admin_user_service: failed saving user: %w", err)
		}
		if loses {
			if err := tx.RevokeUserAccess(ctx, after.TenantID, after.ID); err != nil {
				return fmt.Errorf("admin_user_service: failed ending the access of the user: %w", err)
			}
		}
		return nil
	})
}

func overlayUserProfile(u *model.UserProfile, cmd port.PatchUserCommand) *port.ValidationError {
	u.PreferredUsername = strings.TrimSpace(cmd.Username)
	u.FirstName, u.LastName = strings.TrimSpace(cmd.FirstName), strings.TrimSpace(cmd.LastName)
	u.Email = strings.TrimSpace(cmd.Email)
	u.Name = strings.TrimSpace(u.FirstName + " " + u.LastName)
	return validateUserProfile(*u)
}

func overlayUserStatus(u *model.UserProfile, cmd port.PatchUserCommand) {
	u.EmailVerified, u.Blocked, u.LifecycleState = cmd.EmailVerified, cmd.Blocked, cmd.Lifecycle
}

// saveUser writes the profile and turns a uniqueness conflict into a message for the field that caused it.
func (s *AdminUserService) saveUser(ctx context.Context, u model.UserProfile) error {
	u.UpdatedAt = s.clock.Now()
	if err := s.checkUnique(ctx, u); err != nil {
		return err
	}
	if err := s.adminStorage.UpdateUserProfile(ctx, u.TenantID, u.PartitionID, u); err != nil {
		return fmt.Errorf("admin_user_service: failed saving user: %w", err)
	}
	return nil
}

// checkUnique makes sure another user of the partition does not already hold the username or email address.
func (s *AdminUserService) checkUnique(ctx context.Context, u model.UserProfile) error {
	verr := port.NewValidationError()
	if other, err := s.storage.GetUserProfileByPreferredUsername(ctx, u.TenantID, u.PartitionID, u.PreferredUsername); err == nil && other.ID != u.ID {
		verr.Add("username", port.ErrUsernameAlreadyExists.Error())
	}
	if other, err := s.storage.FindProfileByEmail(ctx, u.TenantID, u.PartitionID, u.Email); err == nil && other.ID != u.ID {
		verr.Add("email", port.ErrEmailAlreadyExists.Error())
	}
	if verr.HasErrors() {
		return verr
	}
	return nil
}

// resetPassword sets a new password for the user's local account. A failed save is reported, never swallowed. The new password, the
// end of the lockout, the end of everything the user held under the old password, and the record that says it was done are one
// transaction: a password that was reset without the record is a takeover nobody can see, and a session that survives a reset is
// the one the reset was meant to end. The event says that a password was set, by whom, and never the password.
func (s *AdminUserService) resetPassword(ctx context.Context, tenant *model.Tenant, user *model.UserProfile, cmd port.PatchUserCommand) error {
	if verr := validateNewPassword(cmd.NewPassword); verr.HasErrors() {
		return verr
	}
	providers, err := s.storage.GetIdentityProviders(ctx, cmd.TenantID)
	if err != nil {
		return fmt.Errorf("admin_user_service: failed reading providers: %w", err)
	}
	local := localProviderOf(providers, user.PartitionID)
	if local == nil {
		verr := port.NewValidationError()
		verr.Add("new_password", "this partition has no local accounts provider, so there is no password to set")
		return verr
	}

	hash, err := s.crypto.HashCredential(cmd.NewPassword)
	if err != nil {
		return fmt.Errorf("admin_user_service: failed hashing password: %w", err)
	}
	now := s.clock.Now()
	cred := model.PasswordCredential{UserProfileID: user.ID, IdentityProviderID: local.ID, Argon2Hash: hash, CreatedAt: now, UpdatedAt: now}
	change := userChange(model.AdminPasswordResetEvent, tenant, cmd.Actor, *user)
	change.severity = model.AuditSeverityWarning
	change.details["provider_id"] = local.ID.String()
	return s.inOneTransaction(ctx, change, func(tx port.Storage, _ port.AdminStorage) error {
		if err := tx.SavePasswordCredential(ctx, cred); err != nil {
			return fmt.Errorf("admin_user_service: failed saving password: %w", err)
		}
		// A reset also ends an existing lockout, otherwise the user could still not sign in with the new password.
		if err := tx.ResetPasswordCounters(ctx, cmd.TenantID, user.PartitionID, user.ID, local.ID); err != nil {
			return fmt.Errorf("admin_user_service: failed clearing lockout: %w", err)
		}
		if err := tx.RevokeUserAccess(ctx, cmd.TenantID, user.ID); err != nil {
			return fmt.Errorf("admin_user_service: failed ending the access that the old password gave: %w", err)
		}
		return nil
	})
}
