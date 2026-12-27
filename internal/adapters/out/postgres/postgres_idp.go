package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func (s *PostgresStorage) CreateIdentityProvider(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) error {
	configJSON, err := json.Marshal(provider.Config)
	if err != nil {
		return fmt.Errorf("marshal provider config: %w", err)
	}

	err = s.queries.CreateIdentityProvider(ctx, sqlcdb.CreateIdentityProviderParams{
		ID:          toPGUUID(provider.ID),
		IdpType:     provider.IDPType,
		Enabled:     provider.Enabled,
		AliasName:   provider.Alias,
		Config:      configJSON,
		Name:        provider.Name,
		PartitionID: provider.PartitionID,
		Issuer:      provider.Issuer,
		IsSystem:    provider.IsSystem,
		TenantUuid:  toPGUUID(tenantID),
	})
	if err != nil {
		// The (tenant, alias) key backs the rule the service checks first; a concurrent create can still reach it.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "uq_identity_providers_tenant_alias" {
			return fmt.Errorf("create identity provider: %w", port.ErrAliasAlreadyExists)
		}
		return fmt.Errorf("create identity provider: %w", err)
	}
	return nil
}

func (s *PostgresStorage) GetIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	rows, err := s.queries.GetIdentityProviders(ctx, toPGUUID(tenantID))
	if err != nil {
		return nil, fmt.Errorf("get identity providers collection: %w", err)
	}

	providers := make([]model.IdentityProvider, len(rows))
	for i, row := range rows {
		providerUUID, err := pgUUIDToUUID(row.ID)
		if err != nil {
			return nil, fmt.Errorf("parse provider UUID at index %d: %w", i, err)
		}
		parsedCreatedAt, _ := pgTimestamptzToTime(row.CreatedAt)
		parsedUpdatedAt, _ := pgTimestamptzToTime(row.UpdatedAt)

		var providerCfg model.IdentityProviderConfig
		if len(row.Config) > 0 {
			_ = json.Unmarshal(row.Config, &providerCfg)
		}

		var issuer string
		if row.Issuer != nil {
			issuer = *row.Issuer
		}

		providers[i] = model.IdentityProvider{
			ID:          providerUUID,
			TenantID:    tenantID,
			IDPType:     row.IdpType,
			Enabled:     row.Enabled,
			Alias:       row.Alias,
			Name:        row.Name,
			PartitionID: row.PartitionID,
			Issuer:      issuer,
			IsSystem:    row.IsSystem,
			Config:      providerCfg,
			CreatedAt:   parsedCreatedAt,
			UpdatedAt:   parsedUpdatedAt,
		}
	}
	return providers, nil
}

func (s *PostgresStorage) GetIdentityProvidersByUUIDs(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]model.IdentityProvider, error) {
	// Map slice items cleanly into pgtype matrix formats
	pgUUIDs := make([]pgtype.UUID, len(ids))
	for i, id := range ids {
		pgUUIDs[i] = toPGUUID(id)
	}

	rows, err := s.queries.GetIdentityProvidersByUUIDs(ctx, sqlcdb.GetIdentityProvidersByUUIDsParams{
		IdpUuids:   pgUUIDs,
		TenantUuid: toPGUUID(tenantID),
	})
	if err != nil {
		return nil, fmt.Errorf("get identity providers by uuids slice: %w", err)
	}

	providers := make([]model.IdentityProvider, len(rows))
	for i, row := range rows {
		providerUUID, err := pgUUIDToUUID(row.ID)
		if err != nil {
			return nil, fmt.Errorf("parse slice items at index %d: %w", i, err)
		}
		parsedCreatedAt, _ := pgTimestamptzToTime(row.CreatedAt)
		parsedUpdatedAt, _ := pgTimestamptzToTime(row.UpdatedAt)

		var providerCfg model.IdentityProviderConfig
		if len(row.Config) > 0 {
			_ = json.Unmarshal(row.Config, &providerCfg)
		}

		var issuer string
		if row.Issuer != nil {
			issuer = *row.Issuer
		}

		providers[i] = model.IdentityProvider{
			ID:          providerUUID,
			TenantID:    tenantID,
			IDPType:     row.IdpType,
			Enabled:     row.Enabled,
			Alias:       row.Alias,
			Name:        row.Name,
			PartitionID: row.PartitionID,
			Issuer:      issuer,
			IsSystem:    row.IsSystem,
			Config:      providerCfg,
			CreatedAt:   parsedCreatedAt,
			UpdatedAt:   parsedUpdatedAt,
		}
	}
	return providers, nil
}

// GetIdentityProvidersByTypeAndPartition pulls all matching trust records from the database layer.
func (s *PostgresStorage) GetIdentityProvidersByTypeAndPartition(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, idpType string) ([]model.IdentityProvider, error) {
	rows, err := s.queries.GetIdentityProvidersByTypeAndPartition(ctx, sqlcdb.GetIdentityProvidersByTypeAndPartitionParams{
		PartitionID: partitionID,
		IdpType:     idpType,
		TenantUuid:  toPGUUID(tenantUUID),
	})
	if err != nil {
		return nil, err
	}

	providers := make([]model.IdentityProvider, 0, len(rows))
	for _, row := range rows {
		var config model.IdentityProviderConfig
		if len(row.Config) > 0 {
			if err := json.Unmarshal(row.Config, &config); err != nil {
				continue
			}
		}

		parsedID, err := uuid.Parse(row.ID.String())
		if err != nil {
			continue
		}

		var issuerStr string
		if row.Issuer != nil {
			issuerStr = *row.Issuer
		}

		providers = append(providers, model.IdentityProvider{
			ID:          parsedID,
			TenantID:    tenantUUID,
			IDPType:     row.IdpType,
			Enabled:     row.Enabled,
			Alias:       row.Alias,
			Name:        row.Name,
			PartitionID: row.PartitionID,
			Issuer:      issuerStr,
			IsSystem:    row.IsSystem,
			Config:      config,
			CreatedAt:   row.CreatedAt.Time,
			UpdatedAt:   row.UpdatedAt.Time,
		})
	}

	return providers, nil
}

func (s *PostgresStorage) GetIdentityProviderByAlias(ctx context.Context, tenantID uuid.UUID, alias string) (*model.IdentityProvider, error) {
	row, err := s.queries.GetIdentityProviderByAlias(ctx, sqlcdb.GetIdentityProviderByAliasParams{
		IdpAlias:   alias,
		TenantUuid: toPGUUID(tenantID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("identity provider alias %s not found: %w", alias, port.ErrIdentityProviderNotFound)
		}
		return nil, fmt.Errorf("get identity provider by alias: %w", err)
	}

	providerUUID, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("parse provider UUID: %w", err)
	}
	parsedCreatedAt, _ := pgTimestamptzToTime(row.CreatedAt)
	parsedUpdatedAt, _ := pgTimestamptzToTime(row.UpdatedAt)

	var providerCfg model.IdentityProviderConfig
	if len(row.Config) > 0 {
		if err := json.Unmarshal(row.Config, &providerCfg); err != nil {
			return nil, fmt.Errorf("unmarshal provider config: %w", err)
		}
	}

	var issuer string
	if row.Issuer != nil {
		issuer = *row.Issuer
	}

	return &model.IdentityProvider{
		ID:          providerUUID,
		TenantID:    tenantID,
		IDPType:     row.IdpType,
		Enabled:     row.Enabled,
		Alias:       row.Alias,
		Name:        row.Name,
		PartitionID: row.PartitionID,
		Issuer:      issuer,
		IsSystem:    row.IsSystem,
		Config:      providerCfg,
		CreatedAt:   parsedCreatedAt,
		UpdatedAt:   parsedUpdatedAt,
	}, nil
}

// GetIdentityProviderByUUID resolves a singular provider configuration using its unique identifier key.
func (s *PostgresStorage) GetIdentityProviderByUUID(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) (*model.IdentityProvider, error) {
	// 1. Invoke the type-safe generated sqlc query block
	row, err := s.queries.GetIdentityProviderByUUID(ctx, sqlcdb.GetIdentityProviderByUUIDParams{
		IdpUuid:    toPGUUID(idpID),    // $1: Maps securely to pgtype.UUID via existing helper
		TenantUuid: toPGUUID(tenantID), // $2: Maps securely to pgtype.UUID via existing helper
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) { // Protects downstream architecture from leaky DB implementation details
			return nil, fmt.Errorf("identity provider %s not found for tenant %s: %w", idpID, tenantID, port.ErrIdentityProviderNotFound)
		}
		return nil, fmt.Errorf("get identity provider by uuid query failed: %w", err)
	}

	// 2. Perform safe, clean data-type conversion sweeps utilizing your exact internal helpers
	providerUUID, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("parse provider uuid: %w", err)
	}

	parsedCreatedAt, _ := pgTimestamptzToTime(row.CreatedAt)
	parsedUpdatedAt, _ := pgTimestamptzToTime(row.UpdatedAt)

	var providerCfg model.IdentityProviderConfig
	if len(row.Config) > 0 {
		if err := json.Unmarshal(row.Config, &providerCfg); err != nil {
			return nil, fmt.Errorf("unmarshal identity provider configuration payload: %w", err)
		}
	}

	var issuer string
	if row.Issuer != nil {
		issuer = *row.Issuer
	}

	// 3. Reconstruct your clean, unpolluted core domain model instance matching structural rules
	return &model.IdentityProvider{
		ID:          providerUUID,
		TenantID:    tenantID,
		IDPType:     row.IdpType,
		Enabled:     row.Enabled,
		Alias:       row.Alias,
		Name:        row.Name,
		PartitionID: row.PartitionID,
		Issuer:      issuer,
		IsSystem:    row.IsSystem,
		Config:      providerCfg,
		CreatedAt:   parsedCreatedAt,
		UpdatedAt:   parsedUpdatedAt,
	}, nil
}

func (s *PostgresStorage) GetPartitionsWithProviders(ctx context.Context, tenantID uuid.UUID) ([]model.PartitionWithProviders, error) {
	rows, err := s.queries.GetPartitionsWithProviders(ctx, toPGUUID(tenantID))
	if err != nil {
		return nil, fmt.Errorf("storage: failed executing aggregated partitions query: %w", err)
	}

	result := make([]model.PartitionWithProviders, len(rows))
	for i, row := range rows {
		var mappedProviders []model.IdentityProvider

		// Unmarshal the pre-compiled JSON payload array straight out of the database column wire
		if len(row.ProvidersJson) > 0 && string(row.ProvidersJson) != "[]" {
			// Intermediate helper struct to cleanly decode database JSON strings
			type idpJSONRow struct {
				ID          string `json:"id"`
				Alias       string `json:"alias"`
				IDPType     string `json:"idp_type"`
				Enabled     bool   `json:"enabled"`
				PartitionID int64  `json:"partition_id"`
			}
			var jsonRows []idpJSONRow
			if errUnmarshal := json.Unmarshal(row.ProvidersJson, &jsonRows); errUnmarshal == nil {
				for _, jr := range jsonRows {
					parsedID, _ := uuid.Parse(jr.ID)
					mappedProviders = append(mappedProviders, model.IdentityProvider{
						ID:          parsedID,
						Alias:       jr.Alias,
						IDPType:     jr.IDPType,
						Enabled:     jr.Enabled,
						PartitionID: jr.PartitionID,
					})
				}
			}
		}

		result[i] = model.PartitionWithProviders{
			PartitionID:   row.PartitionID,
			PartitionName: row.PartitionName,
			Providers:     mappedProviders,
		}
	}

	return result, nil
}

func (s *PostgresStorage) GetEnabledIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	rows, err := s.queries.GetEnabledIdentityProviders(ctx, toPGUUID(tenantID))
	if err != nil {
		return nil, fmt.Errorf("get active identity providers fleet: %w", err)
	}

	providers := make([]model.IdentityProvider, len(rows))
	for i, row := range rows {
		providerUUID, err := pgUUIDToUUID(row.ID)
		if err != nil {
			return nil, fmt.Errorf("parse active provider UUID at index %d: %w", i, err)
		}
		parsedCreatedAt, _ := pgTimestamptzToTime(row.CreatedAt)
		parsedUpdatedAt, _ := pgTimestamptzToTime(row.UpdatedAt)

		var providerCfg model.IdentityProviderConfig
		if len(row.Config) > 0 {
			_ = json.Unmarshal(row.Config, &providerCfg)
		}

		var issuer string
		if row.Issuer != nil {
			issuer = *row.Issuer
		}

		providers[i] = model.IdentityProvider{
			ID:          providerUUID,
			TenantID:    tenantID,
			IDPType:     row.IdpType,
			Enabled:     row.Enabled,
			Alias:       row.Alias,
			Name:        row.Name,
			PartitionID: row.PartitionID,
			Issuer:      issuer,
			IsSystem:    row.IsSystem,
			Config:      providerCfg,
			CreatedAt:   parsedCreatedAt,
			UpdatedAt:   parsedUpdatedAt,
		}
	}
	return providers, nil
}

// DeleteIdentityProvider removes a non-system provider. Users linked to it lose that link (their identity rows
// cascade). A provider that an application group still allows is refused by the RESTRICT foreign key and reported
// as port.ErrInUse. System providers are refused by the WHERE clause as a second guard behind the domain service.
func (s *PostgresStorage) DeleteIdentityProvider(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM identity_providers
		WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = $1::uuid)
		  AND id = $2::uuid
		  AND is_system = FALSE
	`, toPGUUID(tenantID), toPGUUID(idpID))
	if err != nil {
		return mapReferenceViolation(err, "identity provider")
	}
	if tag.RowsAffected() == 0 {
		return port.ErrIdentityProviderNotFound
	}
	return nil
}

// GetIdentityProviderUsage reports linked users, allowing groups and the last sign-in for every provider.
func (s *PostgresStorage) GetIdentityProviderUsage(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProviderUsage, error) {
	rows, err := s.queries.GetIdentityProviderUsage(ctx, toPGUUID(tenantID))
	if err != nil {
		return nil, fmt.Errorf("storage: failed to read identity provider usage: %w", err)
	}

	usage := make([]model.IdentityProviderUsage, 0, len(rows))
	for _, row := range rows {
		id, err := pgUUIDToUUID(row.ProviderID)
		if err != nil {
			return nil, fmt.Errorf("storage: parse provider id: %w", err)
		}
		groupIDs := make([]uuid.UUID, 0, len(row.GroupIds))
		for _, g := range row.GroupIds {
			gid, _ := pgUUIDToUUID(g)
			groupIDs = append(groupIDs, gid)
		}
		entry := model.IdentityProviderUsage{ProviderID: id, LinkedUsers: int(row.LinkedUsers), GroupIDs: groupIDs, GroupNames: row.GroupNames}
		if row.LastLoginAt.Valid {
			last := row.LastLoginAt.Time
			entry.LastLoginAt = &last
		}
		usage = append(usage, entry)
	}
	return usage, nil
}

// GetIdentityProviderByType resolves an identity provider by its type under a tenant.
func (s *PostgresStorage) GetIdentityProviderByType(ctx context.Context, tenantID uuid.UUID, idpType string) (*model.IdentityProvider, error) {
	providers, err := s.GetIdentityProviders(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, p := range providers {
		if p.IDPType == idpType {
			return &p, nil
		}
	}
	return nil, fmt.Errorf("identity provider type %s not found: %w", idpType, port.ErrIdentityProviderNotFound)
}
