package service

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// Structural constraints matching Section 5.3 data protection parameters [5.3]
var strictUsernameFilter = regexp.MustCompile(`^[a-zA-Z0-9_\-\.\@]+$`)

type UserRegistrationService struct {
	storage            port.Storage
	adminStorage       port.AdminStorage
	userProfileUseCase port.UserProfileUseCase
	clock              port.Clock
	event              port.Event
}

func NewUserRegistrationService(s port.Storage, as port.AdminStorage, upuc port.UserProfileUseCase, cl port.Clock) *UserRegistrationService {
	return &UserRegistrationService{
		storage:            s,
		adminStorage:       as,
		userProfileUseCase: upuc,
		clock:              cl,
	}
}

// requireOpenSignup is the gate of self-service registration: a tenant that has closed registration (the lockdown of
// the administrative tenant is this switch) takes no new account through the sign-up form or by posting to it.
func (s *UserRegistrationService) requireOpenSignup(ctx context.Context, tenantID uuid.UUID) error {
	tenant, err := ensureTenantActive(ctx, s.storage, tenantID)
	if err != nil {
		return err
	}
	if !tenant.Config.AllowSignup {
		return port.ErrRegistrationDisabled
	}
	return nil
}

func (s *UserRegistrationService) RegisterUser(ctx context.Context, cmd port.RegisterUserCommand) (*model.UserProfile, error) {
	profile, err := s.registerUser(ctx, cmd)
	if err != nil {
		s.auditSignUpFailed(ctx, cmd, err)
		return nil, err
	}
	s.auditSignedUp(ctx, cmd, profile)
	return profile, nil
}

// registerUser is the sign-up itself.
func (s *UserRegistrationService) registerUser(ctx context.Context, cmd port.RegisterUserCommand) (*model.UserProfile, error) {
	if err := s.requireOpenSignup(ctx, cmd.TenantID); err != nil {
		return nil, err
	}

	// 1. Load the explicit identity provider passed down from the target login flow context [5.7]
	provider, err := s.storage.GetIdentityProviderByUUID(ctx, cmd.TenantID, cmd.ProviderID)
	if err != nil {
		return nil, fmt.Errorf("registration: target identity provider context unresolvable: %w", err)
	}

	// Safety Gate: Ensure the provider is a local username/password directory and is active [5.7]
	if provider.IDPType != model.UsernamePasswordIDPType || !provider.Enabled {
		return nil, port.ErrRegistrationDisabled
	}

	// 2. Section 5.3 Sanitization: Enforce space trimming and strict byte constraint filters [5.3]
	username := strings.TrimSpace(cmd.Username)
	email := strings.TrimSpace(cmd.Email)
	firstName := strings.TrimSpace(cmd.FirstName)
	lastName := strings.TrimSpace(cmd.LastName)

	// 3. Initialize structured field-specific validation envelope
	valErr := port.NewValidationError()

	if username == "" {
		valErr.Add("username", "username parameter constraint is required")
	} else if len(username) > 64 {
		valErr.Add("username", "username identifier exceeds maximum permitted length of 64 bytes")
	} else if !strictUsernameFilter.MatchString(username) {
		valErr.Add("username", "username contains unauthorized character profiles")
	}

	if email == "" {
		valErr.Add("email", "email address is required")
	} else if len(email) > 255 {
		valErr.Add("email", "email parameter exceeds maximum permitted length of 255 bytes")
	}

	if len(firstName) > 64 {
		valErr.Add("name", "first name exceeds maximum permitted length of 64 bytes")
	}
	if len(lastName) > 64 {
		valErr.Add("name", "last name exceeds maximum permitted length of 64 bytes")
	}

	if len(cmd.Password) < 8 {
		valErr.Add("password", "password must be at least 8 characters long")
	}

	// 4. Intercept and throw if any domain boundary validations failed
	if valErr.HasErrors() {
		return nil, valErr // Throws the compiled field envelope straight back to the handler ring
	}

	if provider.Config.UsernameField == "email" {
		username = email
	}

	now := s.clock.Now()

	// 3. DELEGATION: Route execution via the profile use-case border, passing the definitive CreatedAt clock tick
	profile, err := s.userProfileUseCase.CreateUserProfile(ctx, port.CreateUserProfileCommand{
		TenantID:           cmd.TenantID,
		PartitionID:        provider.PartitionID,
		IdentityProviderID: provider.ID,
		Username:           username,
		Email:              email,
		FirstName:          firstName,
		LastName:           lastName,
		Password:           cmd.Password,
		LifecycleState:     model.LifecycleActivated, // Defaults cleanly to activated on standard signups
		CreatedAt:          now,
	})
	if err != nil {
		return nil, fmt.Errorf("registration: database transaction failed: %w", err)
	}

	return profile, nil
}

// ApproveUserRequest advances a pending profile from REQUESTED to ACTIVATED state [5.7].
func (s *UserRegistrationService) ApproveUserRequest(ctx context.Context, cmd port.ApproveUserCommand) error {
	if _, err := ensureTenantActive(ctx, s.storage, cmd.TenantID); err != nil {
		return err
	}

	// 1. Fetch the user profile safely locked under the correct multi-tenant partition key
	profile, err := s.storage.GetUserProfileByID(ctx, cmd.TenantID, cmd.PartitionID, cmd.ProfileID)
	if err != nil {
		return fmt.Errorf("approval: failed loading targeted profile: %w", err)
	}

	if profile.LifecycleState != model.LifecycleRequested {
		return fmt.Errorf("approval: profile %s is not in a pending request state", cmd.ProfileID)
	}

	// 2. Advance the state properties
	profile.LifecycleState = model.LifecycleActivated
	profile.UpdatedAt = s.clock.Now()

	// 3. Save the modified profile back to the partition table. It is an update: saving an existing profile as a new
	// one is refused as a taken username.
	if err := s.adminStorage.UpdateUserProfile(ctx, cmd.TenantID, cmd.PartitionID, *profile); err != nil {
		return fmt.Errorf("approval: failed committing profile activation state: %w", err)
	}

	return nil
}

func (s *UserRegistrationService) GetSignupContext(ctx context.Context, cmd port.GetSignupContextCommand) (*port.SignupContextResponse, error) {
	if err := s.requireOpenSignup(ctx, cmd.TenantID); err != nil {
		return nil, err
	}

	var interactionSession *model.InteractionSession
	var partitionID int64
	var isDirectAccess = true

	if cmd.InteractionID != "" {
		sessionUUID, err := uuid.Parse(cmd.InteractionID)
		if err == nil {
			var session *model.InteractionSession
			var sessionErr error
			if cmd.ConsumeSession {
				session, sessionErr = s.storage.GetAndConsumeInteractionSession(ctx, cmd.TenantID, sessionUUID)
			} else {
				session, sessionErr = s.storage.GetInteractionSession(ctx, cmd.TenantID, sessionUUID)
			}
			if sessionErr == nil && session != nil {
				interactionSession = session
				isDirectAccess = false
				partitionID = session.PartitionID
			}
		}
	}

	resolvedPartitionID := partitionID
	if isDirectAccess {
		tenant, tenantErr := s.storage.ResolveTenantByUUID(ctx, cmd.TenantID)
		if tenantErr == nil {
			if tenant.DefaultPartition != nil && *tenant.DefaultPartition != 0 {
				resolvedPartitionID = *tenant.DefaultPartition
			} else {
				parts, err := s.storage.GetPartitions(ctx, cmd.TenantID)
				if err == nil && len(parts) > 0 {
					resolvedPartitionID = parts[0].ID
				}
			}
		}
	}

	// Fetch partition-confined username-password providers
	providers, err := s.storage.GetIdentityProvidersByTypeAndPartition(ctx, cmd.TenantID, resolvedPartitionID, model.UsernamePasswordIDPType)
	if err != nil || len(providers) == 0 {
		allProviders, fallbackErr := s.storage.GetEnabledIdentityProviders(ctx, cmd.TenantID)
		if fallbackErr == nil {
			for _, p := range allProviders {
				if p.IDPType == model.UsernamePasswordIDPType {
					providers = append(providers, p)
					break
				}
			}
		}
	}

	var provider *model.IdentityProvider
	if len(providers) > 0 {
		provider = &providers[0]
	}

	return &port.SignupContextResponse{
		Provider:           provider,
		InteractionSession: interactionSession,
	}, nil
}
