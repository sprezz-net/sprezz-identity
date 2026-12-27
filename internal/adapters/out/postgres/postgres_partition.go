package postgres

import (
	"context"
	"errors"
	"fmt"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *PostgresStorage) GetPartitions(ctx context.Context, tenantID uuid.UUID) ([]model.Partition, error) {
	rows, err := s.queries.GetPartitions(ctx, toPGUUID(tenantID))
	if err != nil {
		return nil, fmt.Errorf("get partitions: %w", err)
	}

	partitions := make([]model.Partition, len(rows))
	for i, r := range rows {
		partitions[i] = model.Partition{
			ID:        r.ID,
			TenantID:  tenantID,
			Name:      r.Name,
			AliasName: r.AliasName,
		}
	}
	return partitions, nil
}

// GetPartitionByID resolves a partition's configuration and human-readable string alias
// using its internal numeric ID. Satisfies the updated port.Storage contract.
func (s *PostgresStorage) GetPartitionByID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64) (*model.Partition, error) {
	// 1. Execute the type-safe query loop through the compiled SQLC handler layer
	row, err := s.queries.GetPartitionByID(ctx, sqlcdb.GetPartitionByIDParams{
		PartitionID: partitionID,
		TenantUuid:  toPGUUID(tenantUUID), // Encapsulates standard pgtype mappings natively
	})
	if err != nil {
		// Catch standard missing row matrices to prevent leaky database errors downstream
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("partition with internal id %d not found for tenant %s: %w", partitionID, tenantUUID, port.ErrPartitionNotFound)
		}
		return nil, fmt.Errorf("storage: failed to execute partition id lookup: %w", err)
	}

	// 2. Map the structural database outputs cleanly into your domain model layout
	return &model.Partition{
		ID:        row.ID,
		TenantID:  tenantUUID,
		Name:      row.Name,
		AliasName: row.AliasName, // This provides the string name (e.g. "eu-west") for your JWT "pid" claims
	}, nil
}

// GetPartitionByAlias retrieves a specific data isolation boundary using the clean named parameter mapping.
func (s *PostgresStorage) GetPartitionByAlias(ctx context.Context, tenantID uuid.UUID, alias string) (*model.Partition, error) {
	// FIXED: Replaced legacy "Column1" with the newly generated "TenantUuid" struct key
	row, err := s.queries.GetPartitionByAlias(ctx, sqlcdb.GetPartitionByAliasParams{
		TenantUuid: toPGUUID(tenantID),
		AliasName:  alias,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("get partition by alias: %w", port.ErrPartitionNotFound)
		}
		return nil, fmt.Errorf("get partition by alias: %w", err)
	}

	return &model.Partition{
		ID:        row.ID,
		TenantID:  tenantID,
		Name:      row.Name,
		AliasName: row.AliasName,
	}, nil
}

// CreatePartition registers a fresh tenant partition, matching your updated named parameter fields perfectly.
func (s *PostgresStorage) CreatePartition(ctx context.Context, tenantID uuid.UUID, name, aliasName string) (*model.Partition, error) {
	row, err := s.queries.CreatePartition(ctx, sqlcdb.CreatePartitionParams{
		TenantUuid: toPGUUID(tenantID),
		Name:       name,
		AliasName:  aliasName,
	})
	if err != nil {
		return nil, fmt.Errorf("create partition: %w", err)
	}

	return &model.Partition{
		ID:        row.ID,
		TenantID:  tenantID,
		Name:      row.Name,
		AliasName: row.AliasName,
	}, nil
}
