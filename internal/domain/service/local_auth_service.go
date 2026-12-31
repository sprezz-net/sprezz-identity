package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

type LocalAuthService struct {
	storage port.Storage
	crypto  port.Crypto
	clock   port.Clock
	event   port.Event
}

// WithEvent gives the service the place where failed sign-ons and lockouts are published. Without one nothing is.
func (s *LocalAuthService) WithEvent(e port.Event) *LocalAuthService {
	s.event = e
	return s
}

// auditSignOn publishes the result of a sign-on attempt. The subject is the profile when the account exists. The name
// that was typed is never recorded: on a failed attempt it is often a password typed in the wrong box.
func (s *LocalAuthService) auditSignOn(ctx context.Context, cmd port.LocalLoginCommand, kind model.AuditEventType, outcome model.AuditOutcome, severity model.AuditSeverity, subject, reason string) {
	actor := port.AuditActor{Kind: model.AuditActorAnonymous}
	if subject != "" {
		actor = port.AuditActor{Kind: model.AuditActorUser, ID: subject}
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     kind,
		Outcome:  outcome,
		Severity: severity,
		Actor:    actor,
		Reason:   reason,
		Details:  map[string]string{"provider_id": cmd.ProviderID.String(), "method": "password"},
	})
}

// auditFailedSignOn publishes a SignOnFailedEvent.
func (s *LocalAuthService) auditFailedSignOn(ctx context.Context, cmd port.LocalLoginCommand, subject, reason string) {
	s.auditSignOn(ctx, cmd, model.SignOnFailedEvent, model.AuditOutcomeFailure, model.AuditSeverityNotice, subject, reason)
}

func NewLocalAuthService(s port.Storage, c port.Crypto, cl port.Clock) *LocalAuthService {
	return &LocalAuthService{
		storage: s,
		crypto:  c,
		clock:   cl,
	}
}

// AuthenticateLocalCredentials executes Use Case 1.1 to process native username/password entries.
func (s *LocalAuthService) AuthenticateLocalCredentials(ctx context.Context, cmd port.LocalLoginCommand) (*port.LocalLoginResponse, error) {
	// A deactivated tenant signs nobody in. This is checked before any credential is compared or counted.
	if _, err := ensureTenantActive(ctx, s.storage, cmd.TenantID); err != nil {
		return nil, err
	}

	// Self-resolve PartitionID if zero
	if cmd.PartitionID == 0 {
		tenant, err := s.storage.ResolveTenantByUUID(ctx, cmd.TenantID)
		if err == nil && tenant.DefaultPartition != nil {
			cmd.PartitionID = *tenant.DefaultPartition
		}
	}

	// Self-resolve ProviderID if empty
	if cmd.ProviderID == uuid.Nil {
		providers, err := s.storage.GetEnabledIdentityProviders(ctx, cmd.TenantID)
		if err == nil {
			for _, p := range providers {
				if p.IDPType == model.UsernamePasswordIDPType && p.PartitionID == cmd.PartitionID {
					cmd.ProviderID = p.ID
					break
				}
			}
		}
	}

	// 1. Locate the specific target identity record for this authentication attempt
	identity, err := s.storage.GetUserIdentityByIdentifier(ctx, cmd.TenantID, cmd.PartitionID, cmd.ProviderID, cmd.Identifier)
	if err != nil {
		// Defensive Timing Attack Mitigation: Run a dummy matching cycle
		s.crypto.CompareAgainstDummy(cmd.PlaintextPassword)
		s.auditFailedSignOn(ctx, cmd, "", auditReasonUnknownAccount)
		return nil, port.ErrInvalidCredentials
	}

	// 2. Fetch the target Identity Provider profile to pull threshold rules
	idp, err := s.storage.GetIdentityProviderByUUID(ctx, cmd.TenantID, cmd.ProviderID)
	if err != nil {
		s.crypto.CompareAgainstDummy(cmd.PlaintextPassword)
		s.auditFailedSignOn(ctx, cmd, "", auditReasonUnknownAccount)
		return nil, port.ErrInvalidCredentials
	}

	// 4. PASSWORD DECRYPTION: Fetch password hash and execute Argon2id verification
	passwordCred, err := s.storage.GetPasswordCredentialByProfileID(ctx, cmd.TenantID, cmd.PartitionID, identity.UserProfileID, cmd.ProviderID)
	if err != nil {
		s.crypto.CompareAgainstDummy(cmd.PlaintextPassword)
		s.auditFailedSignOn(ctx, cmd, identity.UserProfileID.String(), auditReasonUnknownAccount)
		return nil, port.ErrInvalidCredentials
	}

	// 3. LAYER 1 SECURITY GATING: Evaluate Provider-Specific Lockouts
	now := s.clock.Now()
	if passwordCred.IsBlocked(now) {
		s.crypto.CompareAgainstDummy(cmd.PlaintextPassword)
		s.auditFailedSignOn(ctx, cmd, identity.UserProfileID.String(), auditReasonLocked)
		return nil, port.ErrAccountTemporarilyLocked
	}

	// Option 2 (Fixed Window): reset if block has elapsed
	if passwordCred.BlockedUntil != nil && now.After(*passwordCred.BlockedUntil) {
		_ = s.storage.ResetPasswordCounters(ctx, cmd.TenantID, cmd.PartitionID, identity.UserProfileID, cmd.ProviderID)
		passwordCred.FailedVerificationCount = 0
		passwordCred.BlockedUntil = nil
	}

	// Execute actual hash check using your existing crypto interface binding method
	match, err := s.crypto.CompareCredential(passwordCred.Argon2Hash, cmd.PlaintextPassword)
	if errors.Is(err, port.ErrBusy) {
		// No verdict was reached, so this is neither a failed attempt (it would count toward the lockout of the account,
		// which a flood of requests could use to lock people out) nor a success.
		return nil, port.ErrBusy
	}
	if err != nil || !match {
		s.recordFailedPassword(ctx, cmd, identity.UserProfileID, passwordCred, idp, now)
		return nil, port.ErrInvalidCredentials
	}

	// 5. LAYER 2 SECURITY GATING: Evaluate Global Profile Lifecycles
	profile, err := s.storage.GetUserProfileByID(ctx, cmd.TenantID, cmd.PartitionID, identity.UserProfileID)
	if err != nil {
		return nil, port.ErrInvalidCredentials
	}

	// Evaluates the dual-return model signature guard rule
	allowed, loginErr := profile.IsLoginAllowed()
	if !allowed || loginErr != nil {
		switch {
		case errors.Is(loginErr, model.ErrAccountBlocked):
			s.auditFailedSignOn(ctx, cmd, profile.ID.String(), auditReasonBlocked)
			return nil, port.ErrAccountBlocked
		case errors.Is(loginErr, model.ErrAccountNotActivated):
			s.auditFailedSignOn(ctx, cmd, profile.ID.String(), auditReasonNotActivated)
			return nil, port.ErrActivationRequired
		default:
			return nil, port.ErrInvalidCredentials
		}
	}

	// 6. SUCCESS: Wipe metric tracks and return operational boundaries
	if passwordCred.FailedVerificationCount > 0 {
		_ = s.storage.ResetPasswordCounters(ctx, cmd.TenantID, cmd.PartitionID, identity.UserProfileID, cmd.ProviderID)
	}

	// Increment overall usage parameters
	err = s.storage.TrackUserLogin(ctx, cmd.TenantID, cmd.PartitionID, identity.UserProfileID, cmd.ProviderID, cmd.Identifier, s.clock.Now())
	if err != nil {
		slog.Error("LocalAuthService: failed to execute unified login metrics tracking", "err", err)
	}

	s.auditSignOn(ctx, cmd, model.SignOnEvent, model.AuditOutcomeSuccess, model.AuditSeverityInfo, profile.ID.String(), "")

	sessionID := uuid.New().String()

	return &port.LocalLoginResponse{
		UserProfileID: profile.ID,
		PartitionID:   profile.PartitionID,
		SessionID:     sessionID,
		Subject:       profile.ID.String(),
	}, nil
}

// recordFailedPassword counts a wrong password toward the lockout and publishes what happened: the failed sign-on, and
// when this attempt reached the limit, the lockout of the account.
func (s *LocalAuthService) recordFailedPassword(ctx context.Context, cmd port.LocalLoginCommand, profileID uuid.UUID, cred *model.PasswordCredential, idp *model.IdentityProvider, now time.Time) {
	locked, err := s.handleFailedPasswordAttempt(ctx, cmd.TenantID, cmd.PartitionID, profileID, cmd.ProviderID, cred, idp, now)
	if err != nil {
		slog.Error("LocalAuthService: failed to record a failed password attempt", "err", err)
	}
	s.auditFailedSignOn(ctx, cmd, profileID.String(), auditReasonBadPassword)
	if locked {
		s.auditSignOn(ctx, cmd, model.AccountLockedEvent, model.AuditOutcomeDenied, model.AuditSeverityWarning, profileID.String(), "too_many_failed_attempts")
	}
}

// handleFailedPasswordAttempt increments thresholds and handles administrative blocking conditions.
func (s *LocalAuthService) handleFailedPasswordAttempt(
	ctx context.Context,
	tenantID uuid.UUID,
	partitionID int64,
	userProfileID uuid.UUID,
	providerID uuid.UUID,
	passwordCred *model.PasswordCredential,
	idp *model.IdentityProvider,
	now time.Time,
) (bool, error) {
	nextFailureCount := passwordCred.FailedVerificationCount + 1
	var blockedUntil *time.Time

	if nextFailureCount >= idp.Config.MaxFailedVerificationCount {
		cooldownDuration := time.Duration(idp.Config.PasswordBlockedTime) * time.Second
		exp := now.Add(cooldownDuration)
		blockedUntil = &exp
	}

	err := s.storage.UpdatePasswordLockoutState(ctx, tenantID, partitionID, userProfileID, providerID, nextFailureCount, &now, blockedUntil)
	if err != nil {
		return false, fmt.Errorf("auth_service: failed to commit security lockout metric state: %w", err)
	}
	return blockedUntil != nil, nil
}

func (s *LocalAuthService) GetLoginContext(ctx context.Context, cmd port.GetLoginContextCommand) (*port.LoginContextResponse, error) {
	slog.Debug("GetLoginContext: starting context resolution", "tenant_id", cmd.TenantID, "interaction_id", cmd.InteractionID, "idp_hint_query", cmd.IDPHintQuery)

	// 1. Fetch Tenant configuration permissions
	tenant, err := ensureTenantActive(ctx, s.storage, cmd.TenantID)
	if err != nil {
		slog.Error("GetLoginContext: failed resolving tenant context", "tenant_id", cmd.TenantID, "err", err)
		return nil, fmt.Errorf("local_auth_service: failed resolving tenant context: %w", err)
	}

	var allowSignup bool
	var tenantBaseURI string
	if tenant != nil {
		allowSignup = tenant.Config.AllowSignup
		tenantBaseURI = tenant.GetBaseURI()
	}

	// 2. Fetch enabled providers for the tenant
	allProviders, err := s.storage.GetEnabledIdentityProviders(ctx, cmd.TenantID)
	if err != nil {
		slog.Error("GetLoginContext: failed gathering enabled providers", "tenant_id", cmd.TenantID, "err", err)
		return nil, fmt.Errorf("local_auth_service: failed gathering enabled providers: %w", err)
	}

	slog.Debug("GetLoginContext: retrieved active providers count", "count", len(allProviders))

	// 3. Fetch interaction session if interaction ID is provided
	var interactionSession *model.InteractionSession
	var allowedIDPs []string
	var partitionID int64
	var isDirectAccess = true
	var group *model.ApplicationGroup

	if tenant != nil {
		if tenant.DefaultPartition != nil && *tenant.DefaultPartition != 0 {
			partitionID = *tenant.DefaultPartition
		} else {
			parts, err := s.storage.GetPartitions(ctx, cmd.TenantID)
			if err == nil && len(parts) > 0 {
				partitionID = parts[0].ID
			}
		}
	}

	if cmd.InteractionID != "" {
		sessionUUID, err := uuid.Parse(cmd.InteractionID)
		if err == nil {
			session, err := s.storage.GetInteractionSession(ctx, cmd.TenantID, sessionUUID)
			if err == nil && session != nil {
				interactionSession = session
				isDirectAccess = false
				if session.PartitionID != 0 {
					partitionID = session.PartitionID
				}

				slog.Debug("GetLoginContext: interaction session found", "client_id", session.ClientID, "idp_hint", session.IDPHint, "expires_at", session.ExpiresAt)

				_, _, grp, grpErr := s.storage.GetApplicationByClientID(ctx, cmd.TenantID, session.ClientID)
				if grpErr != nil {
					slog.Warn("GetLoginContext: GetApplicationByClientID failed to resolve group", "client_id", session.ClientID, "err", grpErr)
				}
				group = grp

				if session.IDPHint != "" {
					allowedIDPs = []string{session.IDPHint}
				} else if group != nil && len(group.AllowedIDPIDs) > 0 {
					permittedIDPs, err := s.storage.GetIdentityProvidersByUUIDs(ctx, cmd.TenantID, group.AllowedIDPIDs)
					if err == nil {
						for _, p := range permittedIDPs {
							if p.Enabled {
								allowedIDPs = append(allowedIDPs, p.Alias)
							}
						}
					} else {
						slog.Error("GetLoginContext: GetIdentityProvidersByUUIDs failed", "allowed_ids", group.AllowedIDPIDs, "err", err)
					}
				}
			} else {
				slog.Warn("GetLoginContext: interaction ID passed but session not found or error loading", "err", err)
			}
		}
	}

	slog.Debug("GetLoginContext: evaluated routing context", "isDirectAccess", isDirectAccess, "partition_id", partitionID, "allowedIDPs", allowedIDPs)

	// 4. Apply provider filtering matching lineage logic
	var finalProviders []model.IdentityProvider
	if isDirectAccess {
		for _, p := range allProviders {
			if p.PartitionID == partitionID {
				finalProviders = append(finalProviders, p)
			}
		}
	} else {
		for _, p := range allProviders {
			for _, allowedAlias := range allowedIDPs {
				if p.Alias == allowedAlias {
					finalProviders = append(finalProviders, p)
					break
				}
			}
		}
	}

	// 5. Resolve default client/group default provider and idp hint redirects
	hint := cmd.IDPHintQuery
	if hint == "" && interactionSession != nil {
		hint = interactionSession.IDPHint
	}
	if hint == "" && group != nil && group.DefaultIDPID != nil {
		idp, err := s.storage.GetIdentityProviderByUUID(ctx, group.TenantID, *group.DefaultIDPID)
		if err == nil && idp != nil {
			hint = idp.Alias
		}
	}

	slog.Debug("GetLoginContext: finalized hint", "resolved_hint", hint)

	var triggerAutoFederatedIDP *model.IdentityProvider
	if hint != "" {
		for _, p := range finalProviders {
			if p.Alias == hint && p.IDPType != model.UsernamePasswordIDPType {
				pCopy := p
				triggerAutoFederatedIDP = &pCopy
				slog.Debug("GetLoginContext: matched auto-redirection hint provider", "alias", p.Alias, "id", p.ID)
				break
			}
		}
	}

	showPasswordForm := false
	var matchedPartition int64
	for _, p := range finalProviders {
		if p.IDPType == model.UsernamePasswordIDPType {
			showPasswordForm = true
			matchedPartition = p.PartitionID
			break
		}
	}

	slog.Debug("GetLoginContext: output options", "show_password_form", showPasswordForm, "matched_partition", matchedPartition, "triggerAutoFederatedIDP_nil", triggerAutoFederatedIDP == nil)

	return &port.LoginContextResponse{
		AllowSignup:              allowSignup,
		Providers:                finalProviders,
		ShowUsernamePasswordForm: showPasswordForm,
		PartitionID:              matchedPartition,
		InteractionSession:       interactionSession,
		TriggerAutoFederatedIDP:  triggerAutoFederatedIDP,
		TenantBaseURI:            tenantBaseURI,
	}, nil
}

func (s *LocalAuthService) GetInteractionSession(ctx context.Context, tenantID uuid.UUID, interactionID string) (*model.InteractionSession, error) {
	if _, err := ensureTenantActive(ctx, s.storage, tenantID); err != nil {
		return nil, err
	}

	uid, err := uuid.Parse(interactionID)
	if err != nil {
		return nil, fmt.Errorf("local_auth_service: invalid interaction ID format: %w", err)
	}
	session, err := s.storage.GetInteractionSession(ctx, tenantID, uid)
	if err != nil {
		return nil, fmt.Errorf("local_auth_service: failed to retrieve interaction session: %w", err)
	}
	return session, nil
}
