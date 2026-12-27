package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// SaveUserProfile provisions user profiles using multi-tenant partition parameters and structural collision validations.
func (s *PostgresStorage) SaveUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
	// 1. Validate boundary collisions against the strict tenant and partition combination walls
	exists, err := s.queries.CheckUserProfileCollision(ctx, sqlcdb.CheckUserProfileCollisionParams{
		TenantUuid:        toPGUUID(tenantID),
		PartitionID:       partitionID,
		PreferredUsername: profile.PreferredUsername,
		Email:             profile.Email,
	})
	if err != nil {
		return fmt.Errorf("collision check user profile: %w", err)
	}
	if exists {
		count, _ := s.queries.CheckExactUsernameCollision(ctx, sqlcdb.CheckExactUsernameCollisionParams{
			TenantUuid:        toPGUUID(tenantID),
			PartitionID:       partitionID,
			PreferredUsername: profile.PreferredUsername,
		})
		if count > 0 {
			return port.ErrUsernameAlreadyExists
		}
		return port.ErrEmailAlreadyExists
	}

	// 2. Commit the initialized entry profile parameters down into the schema
	err = s.queries.SaveUserProfile(ctx, sqlcdb.SaveUserProfileParams{
		ID:                toPGUUID(profile.ID),
		PreferredUsername: profile.PreferredUsername,
		Name:              profile.Name,
		FirstName:         profile.FirstName,
		LastName:          profile.LastName,
		Email:             profile.Email,
		EmailVerified:     profile.EmailVerified,
		PartitionID:       partitionID,
		LifecycleState:    sqlcdb.ProfileLifecycleState(profile.LifecycleState), // Bound cleanly to generated enum type
		Blocked:           profile.Blocked,                                      // Maps orthogonal security flag
		TenantUuid:        toPGUUID(tenantID),
	})
	if err != nil {
		return fmt.Errorf("insert user profile: %w", err)
	}
	return nil
}

func (s *PostgresStorage) SavePasswordCredential(ctx context.Context, credential model.PasswordCredential) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO passwords (user_profile_id, identity_provider_id, password_hash)
		VALUES ($1::uuid, $2::uuid, $3)
		ON CONFLICT (user_profile_id, identity_provider_id) DO UPDATE SET
			password_hash = EXCLUDED.password_hash
	`, toPGUUID(credential.UserProfileID), toPGUUID(credential.IdentityProviderID), credential.Argon2Hash)
	if err != nil {
		return fmt.Errorf("insert/update password credential: %w", err)
	}
	return nil
}

// GetUserProfileByPreferredUsername queries user rows cleanly using the optimized single-index username track.
func (s *PostgresStorage) GetUserProfileByPreferredUsername(ctx context.Context, tenantID uuid.UUID, partitionID int64, username string) (*model.UserProfile, error) {
	row, err := s.queries.GetUserProfileByPreferredUsername(ctx, sqlcdb.GetUserProfileByPreferredUsernameParams{
		PartitionID:       partitionID,
		PreferredUsername: username,
		TenantUuid:        toPGUUID(tenantID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("user profile not found for username %s: %w", username, port.ErrUserProfileNotFound)
		}
		return nil, fmt.Errorf("get user profile by preferred username query: %w", err)
	}

	parsedID, _ := pgUUIDToUUID(row.ID)

	return &model.UserProfile{
		ID:                parsedID,
		TenantID:          tenantID,
		PartitionID:       row.PartitionID,
		PreferredUsername: row.PreferredUsername,
		Name:              row.Name,
		FirstName:         row.FirstName,
		LastName:          row.LastName,
		Email:             row.Email,
		EmailVerified:     row.EmailVerified,
		LifecycleState:    model.ProfileLifecycleState(row.LifecycleState),
		Blocked:           row.Blocked,
		CreatedAt:         pgTimestamptzToTimeOrZero(row.CreatedAt),
		UpdatedAt:         pgTimestamptzToTimeOrZero(row.UpdatedAt),
	}, nil
}

// GetUserProfileByEmail queries user rows cleanly using the optimized single-index email track.
func (s *PostgresStorage) GetUserProfileByEmail(ctx context.Context, tenantID uuid.UUID, partitionID int64, email string) (*model.UserProfile, error) {
	row, err := s.queries.GetUserProfileByEmail(ctx, sqlcdb.GetUserProfileByEmailParams{
		PartitionID: partitionID,
		Email:       email,
		TenantUuid:  toPGUUID(tenantID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("user profile not found for email %s: %w", email, port.ErrUserProfileNotFound)
		}
		return nil, fmt.Errorf("get user profile by email query: %w", err)
	}

	parsedID, _ := pgUUIDToUUID(row.ID)

	return &model.UserProfile{
		ID:                parsedID,
		TenantID:          tenantID,
		PartitionID:       row.PartitionID,
		PreferredUsername: row.PreferredUsername,
		Name:              row.Name,
		FirstName:         row.FirstName,
		LastName:          row.LastName,
		Email:             row.Email,
		EmailVerified:     row.EmailVerified,
		LifecycleState:    model.ProfileLifecycleState(row.LifecycleState),
		Blocked:           row.Blocked,
		CreatedAt:         pgTimestamptzToTimeOrZero(row.CreatedAt),
		UpdatedAt:         pgTimestamptzToTimeOrZero(row.UpdatedAt),
	}, nil
}

// GetUserProfileByID fetches one user profile by its ID, scoped to the tenant and the partition.
func (s *PostgresStorage) GetUserProfileByID(
	ctx context.Context,
	tenantUUID uuid.UUID,
	partitionID int64,
	profileID uuid.UUID,
) (*model.UserProfile, error) {

	arg := sqlcdb.GetUserProfileByIDParams{
		TenantUuid:  toPGUUID(tenantUUID),
		PartitionID: partitionID,
		ID:          toPGUUID(profileID),
	}

	row, err := s.queries.GetUserProfileByID(ctx, arg)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("storage: user profile not found for partition %d: %w", partitionID, port.ErrUserProfileNotFound)
		}
		return nil, fmt.Errorf("storage: database error during partitioned profile lookup: %w", err)
	}

	return &model.UserProfile{
		ID:                row.ID.Bytes,
		TenantID:          tenantUUID,
		PartitionID:       row.PartitionID,
		PreferredUsername: row.PreferredUsername,
		Name:              row.Name,
		FirstName:         row.FirstName,
		LastName:          row.LastName,
		Email:             row.Email,
		EmailVerified:     row.EmailVerified,
		Blocked:           row.Blocked,
		LifecycleState:    model.ProfileLifecycleState(row.LifecycleState),
		CreatedAt:         pgTimestamptzToTimeOrZero(row.CreatedAt),
		UpdatedAt:         pgTimestamptzToTimeOrZero(row.UpdatedAt),
	}, nil
}

// GetUserProfileByIDAndPartitionAlias resolves a partitioned user profile using the stateless string partition alias [5.7].
func (s *PostgresStorage) GetUserProfileByIDAndPartitionAlias(
	ctx context.Context,
	tenantID uuid.UUID,
	partitionAlias string,
	profileID uuid.UUID,
) (*model.UserProfile, error) {

	// 1. Pack the clean domain types straight into your compiled sqlc parameter structure
	arg := sqlcdb.GetUserProfileByIDAndPartitionAliasParams{
		TenantUuid:     toPGUUID(tenantID),
		PartitionAlias: partitionAlias,
		ID:             toPGUUID(profileID),
	}

	// 2. Execute the indexed CTE query transaction over the sqlc receiver
	row, err := s.queries.GetUserProfileByIDAndPartitionAlias(ctx, arg)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("storage: partitioned user profile %s not found: %w", profileID, port.ErrUserProfileNotFound)
		}
		return nil, fmt.Errorf("storage: database error during alias-joined profile query: %w", err)
	}

	// 3. Re-map the generated sqlc types safely back into your decoupled domain model format [3.1]
	parsedID, _ := pgUUIDToUUID(row.ID)

	return &model.UserProfile{
		ID:                parsedID,
		TenantID:          tenantID,
		PartitionID:       row.PartitionID,
		PreferredUsername: row.PreferredUsername,
		Name:              row.Name,
		FirstName:         row.FirstName,
		LastName:          row.LastName,
		Email:             row.Email,
		EmailVerified:     row.EmailVerified,
		LifecycleState:    model.ProfileLifecycleState(row.LifecycleState),
		Blocked:           row.Blocked,
		CreatedAt:         pgTimestamptzToTimeOrZero(row.CreatedAt),
		UpdatedAt:         pgTimestamptzToTimeOrZero(row.UpdatedAt),
	}, nil
}

// GetUserProfileByIdentifier fetches a user profile row matching a specific identity provider
// under strict multi-tenant partition isolation rules.
func (s *PostgresStorage) GetUserProfileByIdentifier(
	ctx context.Context,
	tenantUUID uuid.UUID,
	partitionID int64,
	providerID uuid.UUID,
	identifier string,
) (*model.UserProfile, error) {

	// 1. Pack parameters into the type-safe compiled sqlc container params struct [3.1]
	arg := sqlcdb.GetUserProfileByIdentifierParams{
		PartitionID:        partitionID,
		IdentityProviderID: toPGUUID(providerID),
		Identifier:         strings.TrimSpace(identifier),
		TenantUuid:         toPGUUID(tenantUUID), // Materialized CTE parameter hook [5.7]
	}

	// 2. Execute the indexed database query pass over the queries repository handle [3.1]
	row, err := s.queries.GetUserProfileByIdentifier(ctx, arg)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("storage: user profile context not found for provider: %w", port.ErrUserProfileNotFound)
		}
		return nil, fmt.Errorf("storage: database error during provider-scoped profile lookup: %w", err)
	}

	// 3. Unpack type-safe pgtype database columns back into your decoupled domain model layout [3.1]
	parsedID, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("storage: corrupt user profile identifier layout: %w", err)
	}

	return &model.UserProfile{
		ID:                parsedID,
		TenantID:          tenantUUID,
		PartitionID:       row.PartitionID,
		PreferredUsername: row.PreferredUsername,
		Name:              row.Name,
		FirstName:         row.FirstName,
		LastName:          row.LastName,
		Email:             row.Email,
		EmailVerified:     row.EmailVerified,
		LifecycleState:    model.ProfileLifecycleState(row.LifecycleState), // Safely casts sqlcdb.ProfileLifecycleState to domain string types [3.1]
		Blocked:           row.Blocked,
		CreatedAt:         pgTimestamptzToTimeOrZero(row.CreatedAt),
		UpdatedAt:         pgTimestamptzToTimeOrZero(row.UpdatedAt),
	}, nil
}

func (s *PostgresStorage) GetPasswordCredential(ctx context.Context, userProfileID uuid.UUID, providerID uuid.UUID) (*model.PasswordCredential, error) {
	var hash string
	var createdAt, updatedAt pgtype.Timestamptz
	err := s.pool.QueryRow(ctx, `
		SELECT password_hash, created_at, updated_at
		FROM passwords
		WHERE user_profile_id = $1::uuid AND identity_provider_id = $2::uuid
	`, toPGUUID(userProfileID), toPGUUID(providerID)).Scan(&hash, &createdAt, &updatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("password credential not found: %w", port.ErrPasswordCredentialNotFound)
		}
		return nil, fmt.Errorf("get password credential: %w", err)
	}
	parsedCreatedAt, err := pgTimestamptzToTime(createdAt)
	if err != nil {
		return nil, fmt.Errorf("parse created_at: %w", err)
	}
	parsedUpdatedAt, err := pgTimestamptzToTime(updatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse updated_at: %w", err)
	}
	return &model.PasswordCredential{
		UserProfileID:      userProfileID,
		IdentityProviderID: providerID,
		Argon2Hash:         hash,
		CreatedAt:          parsedCreatedAt,
		UpdatedAt:          parsedUpdatedAt,
	}, nil
}

// GetIdentitiesByProfileID queries the persistent relational table layers using an active
// user profile ID and partition key to fetch all linked external identity mapping records.
func (s *PostgresStorage) GetUserIdentitiesByProfileID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, profileID uuid.UUID) ([]model.UserIdentity, error) {
	// 1. Marshall domain primitives cleanly over to driver-native pgtype variables
	var pgTenantUUID pgtype.UUID
	if err := pgTenantUUID.Scan(tenantUUID.String()); err != nil {
		return nil, err
	}

	var pgProfileUUID pgtype.UUID
	if err := pgProfileUUID.Scan(profileID.String()); err != nil {
		return nil, err
	}

	// 2. Delegate execution straight across to your auto-generated SQLC code compiler layer
	rows, err := s.queries.GetUserIdentitiesByProfileID(ctx, sqlcdb.GetUserIdentitiesByProfileIDParams{
		PartitionID:   partitionID,
		UserProfileID: pgProfileUUID,
		TenantUuid:    pgTenantUUID,
	})
	if err != nil {
		return nil, err
	}

	// 3. Hydrate the driver row collections back into a clean slice of un-annotated pure domain model entities
	domainIdentities := make([]model.UserIdentity, 0, len(rows))
	for _, row := range rows {
		parsedIdentUUID, err := uuid.Parse(row.ID.String())
		if err != nil {
			continue
		}

		parsedProviderUUID, err := uuid.Parse(row.IdentityProviderID.String())
		if err != nil {
			continue
		}

		ident := model.UserIdentity{
			ID:                 parsedIdentUUID,
			UserProfileID:      profileID,
			IdentityProviderID: parsedProviderUUID,
			ExternalIdentityID: row.ExternalIdentityID,
			LoginCount:         int(row.LoginCount),
			LastLoginAt:        pgTimestamptzToTimePtr(row.LastLoginAt),
			CoupledAt:          row.CoupledAt.Time,
		}

		domainIdentities = append(domainIdentities, ident)
	}

	return domainIdentities, nil
}

func (s *PostgresStorage) GetIdentityByProfileAndProvider(ctx context.Context, userProfileID uuid.UUID, providerID uuid.UUID) (*model.UserIdentity, error) {
	row, err := s.queries.GetUserIdentityByProfileIDAndProviderID(ctx, sqlcdb.GetUserIdentityByProfileIDAndProviderIDParams{
		UserProfileID:      toPGUUID(userProfileID),
		IdentityProviderID: toPGUUID(providerID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("identity not found: %w", port.ErrIdentityNotFound)
		}
		return nil, fmt.Errorf("get identity: %w", err)
	}

	return &model.UserIdentity{
		ID:                 uuid.UUID(row.ID.Bytes),
		UserProfileID:      userProfileID,
		IdentityProviderID: providerID,
		ExternalIdentityID: row.ExternalIdentityID,
		LoginCount:         int(row.LoginCount),
		LastLoginAt:        pgTimestamptzToTimePtr(row.LastLoginAt),
		CoupledAt:          row.CoupledAt.Time,
	}, nil
}

// GetUserIdentityByProviderAndExternalID handles lookup routing requests for incoming federated validation assertions.
func (s *PostgresStorage) GetUserIdentityByProviderAndExternalID(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, externalID string) (*model.UserIdentity, error) {
	row, err := s.queries.GetUserIdentityByProviderAndExternalID(ctx, sqlcdb.GetUserIdentityByProviderAndExternalIDParams{
		PartitionID:        partitionID,
		IdentityProviderID: toPGUUID(providerID),
		ExternalIdentityID: externalID,
		TenantUuid:         toPGUUID(tenantID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("federated link not found for external id %s: %w", externalID, port.ErrIdentityNotFound)
		}
		return nil, fmt.Errorf("get identity by provider and external ID tracker: %w", err)
	}

	userProfileUUID, err := pgUUIDToUUID(row.UserProfileID)
	if err != nil {
		return nil, fmt.Errorf("parse user profile link uuid: %w", err)
	}

	return &model.UserIdentity{
		ID:                 row.ID.Bytes,
		UserProfileID:      userProfileUUID,
		IdentityProviderID: providerID,
		ExternalIdentityID: row.ExternalIdentityID,
		LoginCount:         int(row.LoginCount),
		LastLoginAt:        pgTimestamptzToTimePtr(row.LastLoginAt),
		CoupledAt:          row.CoupledAt.Time,
	}, nil
}

// GetUserIdentityByIdentifier resolves a user identity mapping using a username or email handle
// from the user_identities table under explicit multi-tenant partition isolation rules.
func (s *PostgresStorage) GetUserIdentityByIdentifier(
	ctx context.Context,
	tenantUUID uuid.UUID,
	partitionID int64,
	providerID uuid.UUID,
	identifier string,
) (*model.UserIdentity, error) {

	// 1. Pack domain parameters into the type-safe compiled sqlc params container [10]
	arg := sqlcdb.GetUserIdentityByIdentifierParams{
		PartitionID:        partitionID,
		IdentityProviderID: toPGUUID(providerID),
		Identifier:         strings.TrimSpace(identifier),
		TenantUuid:         toPGUUID(tenantUUID), // Materialized CTE parameter hook [10]
	}

	// 2. Execute the indexed database query pass over the queries repository handle [10]
	row, err := s.queries.GetUserIdentityByIdentifier(ctx, arg)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("storage: user identity mapping not found: %w", port.ErrIdentityNotFound)
		}
		return nil, fmt.Errorf("storage: database error during identity identifier lookup: %w", err)
	}

	// 3. Unpack type-safe pgtype values back into your decoupled domain model layout [11]
	userProfileID, err := pgUUIDToUUID(row.UserProfileID)
	if err != nil {
		return nil, fmt.Errorf("storage: corrupt profile link identity payload: %w", err)
	}

	identityProviderID, err := pgUUIDToUUID(row.IdentityProviderID)
	if err != nil {
		return nil, fmt.Errorf("storage: corrupt provider link identity payload: %w", err)
	}

	return &model.UserIdentity{
		ID:                 row.ID.Bytes,
		UserProfileID:      userProfileID,
		IdentityProviderID: identityProviderID,
		ExternalIdentityID: row.ExternalIdentityID,
		LoginCount:         int(row.LoginCount),
		LastLoginAt:        pgTimestamptzToTimePtr(row.LastLoginAt),
		CoupledAt:          row.CoupledAt.Time,
	}, nil
}

// FindProfileByEmail queries across global partitions via compiled cross-tenant indexes.
func (s *PostgresStorage) FindProfileByEmail(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, email string) (*model.UserProfile, error) {
	row, err := s.queries.FindProfileByEmail(ctx, sqlcdb.FindProfileByEmailParams{
		TenantUuid:  toPGUUID(tenantUUID),
		PartitionID: partitionID,
		Email:       email,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("user profile not found for email %s: %w", email, port.ErrUserProfileNotFound)
		}
		return nil, fmt.Errorf("find user profile by email: %w", err)
	}

	parsedID, _ := pgUUIDToUUID(row.ID)
	parsedTenantID, _ := pgUUIDToUUID(row.TenantUuid)
	parsedCreatedAt, _ := pgTimestamptzToTime(row.CreatedAt)
	parsedUpdatedAt, _ := pgTimestamptzToTime(row.UpdatedAt)

	return &model.UserProfile{
		ID:                parsedID,
		TenantID:          parsedTenantID,
		PartitionID:       row.PartitionID,
		PreferredUsername: row.PreferredUsername,
		Name:              row.Name,
		FirstName:         row.FirstName,
		LastName:          row.LastName,
		Email:             row.Email,
		EmailVerified:     row.EmailVerified,
		LifecycleState:    model.ProfileLifecycleState(row.LifecycleState),
		Blocked:           row.Blocked,
		CreatedAt:         parsedCreatedAt,
		UpdatedAt:         parsedUpdatedAt,
	}, nil
}

// UpsertUserIdentity commits structural linkage changes during onboarding loops under multi-tenant isolation gates.
func (s *PostgresStorage) UpsertUserIdentity(ctx context.Context, tenantID uuid.UUID, partitionID int64, identity model.UserIdentity) error {
	err := s.queries.UpsertUserIdentity(ctx, sqlcdb.UpsertUserIdentityParams{
		ID:                 toPGUUID(identity.ID),
		PartitionID:        partitionID,
		UserProfileID:      toPGUUID(identity.UserProfileID),
		IdentityProviderID: toPGUUID(identity.IdentityProviderID),
		ExternalIdentityID: identity.ExternalIdentityID,
		LoginCount:         int32(identity.LoginCount),
		LastLoginAt:        toPGTimestamptzPtr(identity.LastLoginAt),
		CoupledAt:          toPGTimestamptz(identity.CoupledAt),
		TenantUuid:         toPGUUID(tenantID),
	})
	if err != nil {
		return fmt.Errorf("upsert user identity parameters mapping block: %w", err)
	}
	return nil
}

// Increments login metrics and couples user
func (s *PostgresStorage) TrackUserLogin(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error {
	return s.queries.TrackUserLogin(ctx, sqlcdb.TrackUserLoginParams{
		TenantUuid:         toPGUUID(tenantID),
		PartitionID:        partitionID,
		UserProfileID:      toPGUUID(profileID),
		IdentityProviderID: toPGUUID(providerID),
		ExternalIdentityID: externalSub,
		LoginTime:          toPGTimestamptz(loginTime),
	})
}

// GetPasswordCredentialByProfileID isolates hash extraction routes safely behind tenant and partition cross-checks.
func (s *PostgresStorage) GetPasswordCredentialByProfileID(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) (*model.PasswordCredential, error) {
	// Invokes the compiled, type-safe sqlc wrapper method passing all isolation boundaries
	row, err := s.queries.GetPasswordCredentialByProfileID(ctx, sqlcdb.GetPasswordCredentialByProfileIDParams{
		PartitionID:        partitionID,
		UserProfileID:      toPGUUID(userProfileID),
		IdentityProviderID: toPGUUID(providerID),
		TenantUuid:         toPGUUID(tenantID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("password signature missing for profile: %w", port.ErrPasswordCredentialNotFound)
		}
		return nil, fmt.Errorf("get password credential by profile ID query failed: %w", err)
	}

	return &model.PasswordCredential{
		UserProfileID:           userProfileID,
		IdentityProviderID:      providerID,
		Argon2Hash:              row.PasswordHash, // Cleanly extracts the string hash value
		FailedVerificationCount: int(row.FailedVerificationCount),
		LastVerificationAttempt: pgTimestamptzToTimePtr(row.LastVerificationAttempt),
		BlockedUntil:            pgTimestamptzToTimePtr(row.BlockedUntil),
		CreatedAt:               pgTimestamptzToTimeOrZero(row.CreatedAt),
		UpdatedAt:               pgTimestamptzToTimeOrZero(row.UpdatedAt),
	}, nil
}

// GetUserProfilesByTenant extracts profiles matching a specified partition context arranged in alphabetical sorting sequence.
func (s *PostgresStorage) GetUserProfilesByTenant(ctx context.Context, tenantID uuid.UUID, partitionID int64) ([]model.UserProfile, error) {
	rows, err := s.queries.GetUserProfilesByTenant(ctx, sqlcdb.GetUserProfilesByTenantParams{
		TenantUuid:  toPGUUID(tenantID),
		PartitionID: partitionID, // Restricts leakage paths strictly inside the slice caller
	})
	if err != nil {
		return nil, fmt.Errorf("get user profiles collection by tenant partition: %w", err)
	}

	profiles := make([]model.UserProfile, len(rows))
	for i, r := range rows {
		parsedID, _ := pgUUIDToUUID(r.ID)

		profiles[i] = model.UserProfile{
			ID:                parsedID,
			TenantID:          tenantID,
			PartitionID:       r.PartitionID,
			PreferredUsername: r.PreferredUsername,
			Name:              r.Name,
			FirstName:         r.FirstName,
			LastName:          r.LastName,
			Email:             r.Email,
			EmailVerified:     r.EmailVerified,
			LifecycleState:    model.ProfileLifecycleState(r.LifecycleState),
			Blocked:           r.Blocked,
			CreatedAt:         pgTimestamptzToTimeOrZero(r.CreatedAt),
			UpdatedAt:         pgTimestamptzToTimeOrZero(r.UpdatedAt),
		}
	}
	return profiles, nil
}

// DeleteUserProfile drops user entries explicitly validating both the target uuid and partitionID layout blocks.
func (s *PostgresStorage) DeleteUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, userID uuid.UUID) error {
	rows, err := s.queries.DeleteUserProfile(ctx, sqlcdb.DeleteUserProfileParams{
		TenantUuid:  toPGUUID(tenantID),
		PartitionID: partitionID,
		ID:          toPGUUID(userID),
	})
	if err != nil {
		return fmt.Errorf("delete user profile transaction block: %w", err)
	}
	if rows == 0 {
		return port.ErrUserProfileNotFound
	}
	return nil
}

// UpdateUserProfile writes changes matching the structural layouts back into your storage rows natively.
func (s *PostgresStorage) UpdateUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
	err := s.queries.UpdateUserProfile(ctx, sqlcdb.UpdateUserProfileParams{
		TenantUuid:        toPGUUID(tenantID),
		PartitionID:       partitionID,
		ID:                toPGUUID(profile.ID),
		PreferredUsername: profile.PreferredUsername,
		Name:              profile.Name,
		FirstName:         profile.FirstName,
		LastName:          profile.LastName,
		Email:             profile.Email,
		EmailVerified:     profile.EmailVerified,
		LifecycleState:    sqlcdb.ProfileLifecycleState(profile.LifecycleState),
		Blocked:           profile.Blocked,
	})
	if err != nil {
		return fmt.Errorf("update user profile structural data layout: %w", err)
	}
	return nil
}

func (s *PostgresStorage) GetUserIdentities(ctx context.Context, userProfileID uuid.UUID) ([]model.UserIdentity, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, user_profile_id, identity_provider_id, external_identity_id, login_count, last_login_at, coupled_at
		FROM user_identities
		WHERE user_profile_id = $1::uuid
	`, toPGUUID(userProfileID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var identities []model.UserIdentity
	for rows.Next() {
		var id, upID, idpID pgtype.UUID
		var extID string
		var loginCount int
		var lastLogin pgtype.Timestamptz
		var coupled pgtype.Timestamptz
		if err := rows.Scan(&id, &upID, &idpID, &extID, &loginCount, &lastLogin, &coupled); err != nil {
			return nil, err
		}
		parsedID, _ := pgUUIDToUUID(id)
		parsedUP, _ := pgUUIDToUUID(upID)
		parsedIDP, _ := pgUUIDToUUID(idpID)
		identities = append(identities, model.UserIdentity{
			ID:                 parsedID,
			UserProfileID:      parsedUP,
			IdentityProviderID: parsedIDP,
			ExternalIdentityID: extID,
			LoginCount:         loginCount,
			LastLoginAt:        pgTimestamptzToTimePtr(lastLogin),
			CoupledAt:          pgTimestamptzToTimeOrZero(coupled),
		})
	}
	return identities, nil
}

func (s *PostgresStorage) DecoupleIdentity(ctx context.Context, userProfileID uuid.UUID, identityProviderID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		DELETE FROM user_identities
		WHERE user_profile_id = $1::uuid AND identity_provider_id = $2::uuid
	`, toPGUUID(userProfileID), toPGUUID(identityProviderID))
	return err
}

// UpdatePasswordLockoutState writes password lockout metrics to postgres.
func (s *PostgresStorage) UpdatePasswordLockoutState(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID, failedCount int, lastAttempt *time.Time, blockedUntil *time.Time) error {
	err := s.queries.UpdatePasswordLockoutState(ctx, sqlcdb.UpdatePasswordLockoutStateParams{
		FailedVerificationCount: int32(failedCount),
		LastVerificationAttempt: toPGTimestamptzPtr(lastAttempt),
		BlockedUntil:            toPGTimestamptzPtr(blockedUntil),
		UserProfileID:           toPGUUID(userProfileID),
		IdentityProviderID:      toPGUUID(providerID),
	})
	if err != nil {
		return fmt.Errorf("update password lockout state: %w", err)
	}
	return nil
}

// ResetPasswordCounters clears password lockout metrics on login success.
func (s *PostgresStorage) ResetPasswordCounters(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) error {
	err := s.queries.ResetPasswordCounters(ctx, sqlcdb.ResetPasswordCountersParams{
		UserProfileID:      toPGUUID(userProfileID),
		IdentityProviderID: toPGUUID(providerID),
	})
	if err != nil {
		return fmt.Errorf("reset password counters: %w", err)
	}
	return nil
}
