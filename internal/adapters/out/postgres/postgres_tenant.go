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
	"github.com/jackc/pgx/v5/pgtype"
)

func (s *PostgresStorage) ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error) {
	row, err := s.queries.ResolveTenantByDomain(ctx, domain)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, port.ErrTenantNotFound
		}
		return nil, fmt.Errorf("resolve tenant by domain: %w", err)
	}

	tenantID, err := pgUUIDToUUID(row.TenantUuid)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant by domain: %w", err)
	}

	createdAt, err := pgTimestamptzToTime(row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant by domain: %w", err)
	}

	updatedAt, err := pgTimestamptzToTime(row.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant by domain: %w", err)
	}

	var cfg model.TenantConfig
	if len(row.Config) > 0 {
		if err := json.Unmarshal(row.Config, &cfg); err != nil {
			return nil, fmt.Errorf("resolve tenant by domain: unmarshal config: %w", err)
		}
	}

	scheme := model.SchemeHttps
	if s.appEnv == "local" {
		scheme = model.SchemeHttp
	}

	return &model.Tenant{
		ID:               tenantID,
		Name:             row.Name,
		Domain:           row.DomainName,
		IsActive:         row.IsActive,
		IsSystem:         row.IsSystem,
		CreatedAt:        createdAt,
		Config:           cfg,
		DefaultPartition: row.DefaultPartition,
		UpdatedAt:        updatedAt,
		Scheme:           scheme,
	}, nil
}

func (s *PostgresStorage) ResolveTenantByUUID(ctx context.Context, tenantID uuid.UUID) (*model.Tenant, error) {
	row, err := s.queries.ResolveTenantByUUID(ctx, toPGUUID(tenantID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, port.ErrTenantNotFound
		}
		return nil, fmt.Errorf("resolve tenant by ID: %w", err)
	}

	resolvedID, err := pgUUIDToUUID(row.TenantUuid)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant by ID: %w", err)
	}

	createdAt, err := pgTimestamptzToTime(row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant by ID: %w", err)
	}

	updatedAt, err := pgTimestamptzToTime(row.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant by ID: %w", err)
	}

	var cfg model.TenantConfig
	if len(row.Config) > 0 {
		if err := json.Unmarshal(row.Config, &cfg); err != nil {
			return nil, fmt.Errorf("resolve tenant by ID: unmarshal config: %w", err)
		}
	}

	scheme := model.SchemeHttps
	if s.appEnv == "local" {
		scheme = model.SchemeHttp
	}

	return &model.Tenant{
		ID:               resolvedID,
		Name:             row.Name,
		Domain:           row.DomainName,
		IsActive:         row.IsActive,
		IsSystem:         row.IsSystem,
		CreatedAt:        createdAt,
		Config:           cfg,
		DefaultPartition: row.DefaultPartition,
		UpdatedAt:        updatedAt,
		Scheme:           scheme,
	}, nil
}

func scanTenantRow(row pgx.Row) (model.Tenant, error) {
	var tenantUUID pgtype.UUID
	var name string
	var domainName string
	var isActive bool
	var isSystem bool
	var createdAt pgtype.Timestamptz
	var configJSON []byte
	var defaultPartition *int64
	var updatedAt pgtype.Timestamptz

	err := row.Scan(&tenantUUID, &name, &domainName, &isActive, &isSystem, &createdAt, &configJSON, &defaultPartition, &updatedAt)
	if err != nil {
		return model.Tenant{}, fmt.Errorf("scan tenant: %w", err)
	}

	parsedID, err := pgUUIDToUUID(tenantUUID)
	if err != nil {
		return model.Tenant{}, fmt.Errorf("parse tenant UUID: %w", err)
	}

	parsedCreatedAt, err := pgTimestamptzToTime(createdAt)
	if err != nil {
		return model.Tenant{}, fmt.Errorf("parse created_at: %w", err)
	}

	parsedUpdatedAt, err := pgTimestamptzToTime(updatedAt)
	if err != nil {
		return model.Tenant{}, fmt.Errorf("parse updated_at: %w", err)
	}

	var cfg model.TenantConfig
	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &cfg); err != nil {
			return model.Tenant{}, fmt.Errorf("unmarshal config: %w", err)
		}
	}

	return model.Tenant{
		ID:               parsedID,
		Name:             name,
		Domain:           domainName,
		IsActive:         isActive,
		IsSystem:         isSystem,
		CreatedAt:        parsedCreatedAt,
		Config:           cfg,
		DefaultPartition: defaultPartition,
		UpdatedAt:        parsedUpdatedAt,
	}, nil
}

func (s *PostgresStorage) GetAllTenants(ctx context.Context) ([]model.Tenant, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT tenant_uuid, name, domain_name, is_active, is_system, created_at, config, default_partition, updated_at
		FROM tenants
		ORDER BY name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("get all tenants: %w", err)
	}
	defer rows.Close()

	scheme := model.SchemeHttps
	if s.appEnv == "local" {
		scheme = model.SchemeHttp
	}

	var tenants []model.Tenant
	for rows.Next() {
		tenant, err := scanTenantRow(rows)
		if err != nil {
			return nil, err
		}
		tenant.Scheme = scheme
		tenants = append(tenants, tenant)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tenants: %w", err)
	}

	return tenants, nil
}

// CreateTenant persists a tenant record and automatically initializes its
// default partition as a single, atomic transactional side effect.
func (s *PostgresStorage) CreateTenant(ctx context.Context, tenant model.Tenant) error {
	// 1. Initialize a transactional block to guarantee strict atomic data safety
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to initiate create tenant transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // Safe fail-secure rollback loop

	txQueries := s.queries.WithTx(tx)
	pgTenantUUID := toPGUUID(tenant.ID)

	// Safely resolve the nullable default partition pointer to a primitive int64
	var defaultPartitionID int64
	if tenant.DefaultPartition != nil {
		defaultPartitionID = *tenant.DefaultPartition
	}

	// Marshal your tenant config matrix safely down to JSON bytes for the jsonb column
	configBytes, err := json.Marshal(tenant.Config)
	if err != nil {
		return fmt.Errorf("storage: failed to marshal tenant config payload: %w", err)
	}

	// 2. Insert or update the root tenant record using your exact column layout structure.
	// Aligned precisely to your true compiled db.CreateTenantParams generated signature.
	internalTenantID, err := txQueries.CreateTenant(ctx, sqlcdb.CreateTenantParams{
		TenantUuid:       pgTenantUUID,
		Name:             tenant.Name,
		DomainName:       tenant.Domain,
		IsActive:         tenant.IsActive,
		IsSystem:         tenant.IsSystem,
		CreatedAt:        toPGTimestamptz(tenant.CreatedAt),
		Config:           configBytes,
		DefaultPartition: defaultPartitionID, // Passed cleanly as a primitive int64
		EncryptedDek:     nil,                // Safely isolated here to satisfy sqlc generation criteria
		DekNonce:         nil,                // Safely isolated here to satisfy sqlc generation criteria
	})
	if err != nil {
		return fmt.Errorf("storage: failed to persist tenant profile row: %w", err)
	}

	// 3. ENCAPSULATED SIDE EFFECT: Verify and automate default partition initialization
	// Uses the int32 primary key returned directly by your compiled row execution pass
	existingPartitions, err := txQueries.GetPartitionsByInternalTenantID(ctx, internalTenantID)
	if err != nil {
		return fmt.Errorf("storage: failed to evaluate pre-existing tenant partitions matrix: %w", err)
	}

	// If no partitions exist yet for this brand new tenant record, create the default boundary block
	if len(existingPartitions) == 0 {
		// Insert the canonical default partition linked to the returned internal integer tenant ID
		newPartition, err := txQueries.InsertPartition(ctx, sqlcdb.InsertPartitionParams{
			TenantID:  internalTenantID, // Satisfies the generated int32 constraint
			Name:      "default",
			AliasName: "default",
		})
		if err != nil {
			return fmt.Errorf("storage: failed to initialize automated default partition: %w", err)
		}

		// Self-link the tenant back to its newly created default partition integer ID instantly
		err = txQueries.UpdateTenantDefaultPartition(ctx, sqlcdb.UpdateTenantDefaultPartitionParams{
			TenantUuid:       pgTenantUUID,
			DefaultPartition: int64(newPartition.ID), // Matches the generated int64 column target
		})
		if err != nil {
			return fmt.Errorf("storage: failed to bind tenant default partition relation node: %w", err)
		}

		// Synchronize your in-memory domain tracking pointer for downstream service consumption code
		allocatedID := int64(newPartition.ID)
		tenant.DefaultPartition = &allocatedID
	}

	// 4. Commit everything down to disk safely
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: failed to lock and commit tenant side-effect transaction: %w", err)
	}

	return nil
}

// DeleteTenant permanently removes a tenant. Every tenant-owned table cascades (migration 00028),
// so this also deletes the tenant's audit trail, keys, sessions, applications and users.
// System tenants are refused by the WHERE clause as a second guard behind the domain service.
func (s *PostgresStorage) DeleteTenant(ctx context.Context, tenantUUID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_uuid = $1 AND is_system = FALSE`, toPGUUID(tenantUUID))
	if err != nil {
		return fmt.Errorf("storage: failed to delete tenant: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return port.ErrTenantNotFound
	}
	return nil
}

// GetAllTenantUsage counts what every tenant owns in a single query.
func (s *PostgresStorage) GetAllTenantUsage(ctx context.Context) ([]model.TenantUsage, error) {
	rows, err := s.queries.GetAllTenantUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("storage: failed to count tenant usage: %w", err)
	}
	usage := make([]model.TenantUsage, 0, len(rows))
	for _, row := range rows {
		id, err := pgUUIDToUUID(row.TenantUuid)
		if err != nil {
			return nil, fmt.Errorf("storage: parse tenant id: %w", err)
		}
		usage = append(usage, model.TenantUsage{
			TenantID: id, Users: int(row.Users), Applications: int(row.Applications), Groups: int(row.Groups),
			Profiles: int(row.Profiles), Providers: int(row.Providers), Partitions: int(row.Partitions),
		})
	}
	return usage, nil
}
