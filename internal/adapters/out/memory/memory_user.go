package memory

import (
	"context"
	"fmt"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// DecoupleIdentity breaks the relational binding link between an internal user profile
// and an external identity provider token namespace inside your in-memory cluster.
func (s *Storage) DecoupleIdentity(ctx context.Context, userProfileID uuid.UUID, identityProviderID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Reconstruct the matching tracking key mapping layout
	key := fmt.Sprintf("%s|%s", userProfileID.String(), identityProviderID.String())

	if _, ok := s.identities[key]; !ok {
		return port.ErrIdentityNotFound
	}

	delete(s.identities, key)
	return nil
}

// GetUserProfilesByTenant lists all administrative user profile entries
// registered under a specific tenant context boundary.
func (s *Storage) GetUserProfilesByTenant(ctx context.Context, tenantID uuid.UUID, partitionID int64) ([]model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var res []model.UserProfile
	for _, p := range s.userProfiles {
		if p.TenantID == tenantID && (partitionID == 0 || p.PartitionID == partitionID) {
			clone := *p
			res = append(res, clone)
		}
	}
	return res, nil
}

// UpdateUserProfile mutates an existing administrative user profile entry
// within the context boundary of a specific tenant.
func (s *Storage) UpdateUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := profile.ID.String()
	existing, ok := s.userProfiles[key]
	if !ok || existing.TenantID != tenantID {
		return port.ErrUserProfileNotFound
	}

	existing.PreferredUsername = profile.PreferredUsername
	existing.Name = profile.Name
	existing.FirstName = profile.FirstName // Preserves split name parameter fields
	existing.LastName = profile.LastName   // Preserves split name parameter fields
	existing.Email = profile.Email
	existing.EmailVerified = profile.EmailVerified
	existing.PartitionID = partitionID
	existing.UpdatedAt = time.Now().UTC()

	return nil
}

func (s *Storage) SaveUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Section 5.3 Collision Check Simulation
	for _, p := range s.userProfiles {
		if p.TenantID == tenantID && p.PartitionID == profile.PartitionID {
			if p.PreferredUsername == profile.PreferredUsername {
				return port.ErrUsernameAlreadyExists
			}
			if profile.Email != "" && p.Email == profile.Email {
				return port.ErrEmailAlreadyExists
			}
		}
	}

	clone := profile
	s.userProfiles[profile.ID.String()] = &clone
	return nil
}

// DeleteUserProfile removes an administrative user profile entry from the persistence mapping.
func (s *Storage) DeleteUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, userID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := userID.String()
	profile, ok := s.userProfiles[key]
	if !ok || profile.TenantID != tenantID {
		return port.ErrUserProfileNotFound
	}

	delete(s.userProfiles, key)
	return nil
}

// GetUserIdentities lists all linked third-party or federated identity mappings
// that belong to a single, specific internal user profile UUID.
func (s *Storage) GetUserIdentities(ctx context.Context, userProfileID uuid.UUID) ([]model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var res []model.UserIdentity
	for _, identity := range s.identities {
		if identity.UserProfileID == userProfileID {
			clone := *identity
			res = append(res, clone)
		}
	}
	return res, nil
}

func (s *Storage) SavePasswordCredential(ctx context.Context, credential model.PasswordCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := fmt.Sprintf("%s|%s", credential.UserProfileID.String(), credential.IdentityProviderID.String())
	s.passwordCredentials[key] = &credential
	return nil
}

func (s *Storage) GetUserProfileByIdentifier(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, identifier string) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, profile := range s.userProfiles {
		if profile.TenantID == tenantID && profile.PartitionID == partitionID && (profile.PreferredUsername == identifier || profile.Email == identifier) {
			clone := *profile
			return &clone, nil
		}
	}
	return nil, port.ErrUserProfileNotFound
}

func (s *Storage) GetUserProfileByID(ctx context.Context, tenantID uuid.UUID, partitionID int64, id uuid.UUID) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	profile, ok := s.userProfiles[id.String()]
	if !ok || profile.TenantID != tenantID {
		return nil, port.ErrUserProfileNotFound
	}
	clone := *profile
	return &clone, nil
}

func (s *Storage) GetPasswordCredentialByProfileID(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) (*model.PasswordCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	credential, ok := s.passwordCredentials[key]
	if !ok {
		return nil, fmt.Errorf("password credential for user %s provider %s: %w", userProfileID, providerID, port.ErrPasswordCredentialNotFound)
	}
	clone := *credential
	return &clone, nil
}

func (s *Storage) UpdatePasswordLockoutState(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID, failedCount int, lastAttempt *time.Time, blockedUntil *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	credential, ok := s.passwordCredentials[key]
	if !ok {
		return fmt.Errorf("password credential for user %s provider %s: %w", userProfileID, providerID, port.ErrPasswordCredentialNotFound)
	}
	credential.FailedVerificationCount = failedCount
	credential.LastVerificationAttempt = lastAttempt
	credential.BlockedUntil = blockedUntil
	return nil
}

func (s *Storage) ResetPasswordCounters(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	credential, ok := s.passwordCredentials[key]
	if !ok {
		return fmt.Errorf("password credential for user %s provider %s: %w", userProfileID, providerID, port.ErrPasswordCredentialNotFound)
	}
	credential.FailedVerificationCount = 0
	credential.BlockedUntil = nil
	return nil
}

func (s *Storage) GetIdentityByProfileAndProvider(ctx context.Context, userProfileID uuid.UUID, providerID uuid.UUID) (*model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	identity, ok := s.identities[key]
	if !ok {
		return nil, fmt.Errorf("identity for user %s provider %s: %w", userProfileID, providerID, port.ErrIdentityNotFound)
	}
	clone := *identity
	return &clone, nil
}

func (s *Storage) GetUserIdentitiesByProfileID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, profileID uuid.UUID) ([]model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.UserIdentity
	for _, ident := range s.identities {
		if ident.UserProfileID == profileID {
			result = append(result, *ident)
		}
	}
	return result, nil
}

func (s *Storage) GetUserIdentityByIdentifier(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, identifier string) (*model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	profile, err := s.GetUserProfileByIdentifier(ctx, tenantID, partitionID, providerID, identifier)
	if err != nil {
		return nil, port.ErrIdentityNotFound
	}

	key := fmt.Sprintf("%s|%s", profile.ID.String(), providerID.String())
	identity, ok := s.identities[key]
	if !ok {
		return nil, port.ErrIdentityNotFound
	}
	clone := *identity
	return &clone, nil
}

func (s *Storage) GetUserIdentityByProviderAndExternalID(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, externalID string) (*model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, identity := range s.identities {
		if identity.IdentityProviderID == providerID && identity.ExternalIdentityID == externalID {
			clone := *identity
			return &clone, nil
		}
	}
	return nil, port.ErrIdentityNotFound
}

// GetUserProfileByPreferredUsername finds a user of the partition by its username.
func (s *Storage) GetUserProfileByPreferredUsername(ctx context.Context, tenantID uuid.UUID, partitionID int64, username string) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, profile := range s.userProfiles {
		if profile.TenantID == tenantID && profile.PartitionID == partitionID && profile.PreferredUsername == username {
			clone := *profile
			return &clone, nil
		}
	}
	return nil, port.ErrUserProfileNotFound
}

func (s *Storage) FindProfileByEmail(ctx context.Context, tenantID uuid.UUID, partitionID int64, email string) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, profile := range s.userProfiles {
		if profile.TenantID == tenantID && profile.PartitionID == partitionID && profile.Email == email {
			clone := *profile
			return &clone, nil
		}
	}

	return nil, port.ErrUserProfileNotFound
}

func (s *Storage) UpsertUserIdentity(ctx context.Context, tenantID uuid.UUID, partitionID int64, identity model.UserIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", identity.UserProfileID.String(), identity.IdentityProviderID.String())
	s.identities[key] = &identity
	return nil
}

func (s *Storage) GetUserProfileByIDAndPartitionAlias(ctx context.Context, tenantID uuid.UUID, partitionAlias string, id uuid.UUID) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	profile, ok := s.userProfiles[id.String()]
	if !ok || profile.TenantID != tenantID {
		return nil, port.ErrUserProfileNotFound
	}
	clone := *profile
	return &clone, nil
}

// TrackUserLogin records a successful authentication event atomically in-memory.
// It exactly mimics our atomic SQL upsert by evaluating if a coupling link exists,
// initializing a fresh one if missing, or incrementing the counters on subsequent hits.
func (s *Storage) TrackUserLogin(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 1. Generate the standard map lookup indexing key pattern
	key := fmt.Sprintf("%s|%s", profileID.String(), providerID.String())

	identity, exists := s.identities[key]
	if !exists || identity == nil {
		// Track A: First-Time Coupling -> Instantiate a brand new relation row entry starting at 1
		newIdentity := &model.UserIdentity{
			ID:                 uuid.New(),
			UserProfileID:      profileID,
			IdentityProviderID: providerID,
			ExternalIdentityID: externalSub,
			CoupledAt:          loginTime,
			LoginCount:         1, // Baseline starts at 1
			LastLoginAt:        &loginTime,
		}
		s.identities[key] = newIdentity
		return nil
	}

	// Track B: Subsequent Logins -> Perform clean in-memory property arithmetic updates
	identity.ExternalIdentityID = externalSub
	identity.LoginCount++
	identity.LastLoginAt = &loginTime

	return nil
}
