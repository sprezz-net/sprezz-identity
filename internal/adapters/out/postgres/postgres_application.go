package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// RegisterApplication persists a lightweight dynamic or static application row to the database.
// It relies on a high-performance CTE to map the domain tenant UUID to the internal database integer transparently.
func (s *PostgresStorage) RegisterApplication(ctx context.Context, app model.Application) error {
	_, err := s.queries.RegisterApplication(ctx, sqlcdb.RegisterApplicationParams{
		ID:               toPGUUID(app.ID),
		TenantUuid:       toPGUUID(app.TenantID), // CTE automatically resolves this to internal DB integer
		ProfileID:        toPGUUID(app.ProfileID),
		GroupID:          toPGUUID(app.GroupID),
		ApplicationName:  app.ApplicationName,
		ClientID:         app.ClientID,
		ClientSecretHash: app.ClientSecretHash,
		IsDynamic:        app.IsDynamic,
		IsEnabled:        app.IsEnabled,
		CreatedAt:        toPGTimestamptz(app.CreatedAt),
		UpdatedAt:        toPGTimestamptz(app.UpdatedAt),
		LastUsedAt:       toPGTimestamptz(app.LastUsedAt),
	})
	if err != nil {
		return fmt.Errorf("insert application instance: %w", mapConstraintViolation(err))
	}
	return nil
}

// GetApplicationByClientID pulls your lightweight identity row joined across its shared profiles and groups.
// It tracks clean, independent timestamp metrics directly from each underlying database layer.
func (s *PostgresStorage) GetApplicationByClientID(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
	row, err := s.queries.GetApplicationByClientID(ctx, sqlcdb.GetApplicationByClientIDParams{
		ClientID:   clientID,
		TenantUuid: toPGUUID(tenantUUID), // Materialized CTE join scans this key in constant O(1) time
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, nil, fmt.Errorf("application %s for tenant %s: %w", clientID, tenantUUID, port.ErrApplicationNotFound)
		}
		return nil, nil, nil, fmt.Errorf("get application by client id: %w", err)
	}

	appID, err := pgUUIDToUUID(row.AppID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse application UUID: %w", err)
	}
	profileID, err := pgUUIDToUUID(row.ProfileID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse profile UUID: %w", err)
	}
	groupID, err := pgUUIDToUUID(row.GroupID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse group UUID: %w", err)
	}

	appCreatedAt, err := pgTimestamptzToTime(row.AppCreatedAt)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse app created_at: %w", err)
	}
	appUpdatedAt, err := pgTimestamptzToTime(row.AppUpdatedAt)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse app updated_at: %w", err)
	}
	appLastUsedAt, err := pgTimestamptzToTime(row.LastUsedAt)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse app last_used_at: %w", err)
	}

	app := &model.Application{
		ID:               appID,
		TenantID:         tenantUUID,
		ProfileID:        profileID,
		GroupID:          groupID,
		ApplicationName:  row.ApplicationName,
		ClientID:         row.ClientID,
		ClientSecretHash: row.ClientSecretHash,
		IsEnabled:        row.AppEnabled,
		IsSystem:         row.AppSystem,
		IsDynamic:        row.IsDynamic,
		CreatedAt:        appCreatedAt,
		UpdatedAt:        appUpdatedAt,
		LastUsedAt:       appLastUsedAt,
	}

	profileAccessLifetime, err := pgIntervalToDuration(row.AccessTokenLifetime)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse profile access lifetime: %w", err)
	}
	profileRefreshLifetime, err := pgIntervalToDuration(row.RefreshTokenLifetime)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse profile refresh lifetime: %w", err)
	}
	profileIDTokenLifetime, err := pgIntervalToDuration(row.IDTokenLifetime)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse profile id token lifetime: %w", err)
	}
	profileUpdatedAt, err := pgTimestamptzToTime(row.ProfileUpdatedAt)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse profile updated_at: %w", err)
	}

	// Convert row.GrantTypes string slice to []model.GrantType slice
	profileGrantTypes := make([]model.GrantType, len(row.GrantTypes))
	for i, gt := range row.GrantTypes {
		profileGrantTypes[i] = model.GrantType(gt)
	}

	// Convert row.ResponseTypes string slice to []model.ResponseType slice
	profileResponseTypes := make([]model.ResponseType, len(row.ResponseTypes))
	for i, rt := range row.ResponseTypes {
		profileResponseTypes[i] = model.ResponseType(rt)
	}

	profile := &model.ApplicationProfile{
		ID:                      profileID,
		TenantID:                tenantUUID,
		ProfileName:             row.ProfileName,
		IsEnabled:               row.ProfileEnabled,
		IsSystem:                row.ProfileSystem,
		TokenEndpointAuthMethod: model.TokenEndpointAuthMethod(row.TokenEndpointAuthMethod),
		GrantTypes:              profileGrantTypes,
		ResponseTypes:           profileResponseTypes,
		AccessTokenLifetime:     profileAccessLifetime,
		RefreshTokenLifetime:    profileRefreshLifetime,
		IDTokenLifetime:         profileIDTokenLifetime,
		EnforceRTR:              row.EnforceRtr,
		RequirePKCE:             row.RequirePkce,
		SigningAlgorithm:        model.SignatureAlgorithm(row.SigningAlgorithm),
		UpdatedAt:               profileUpdatedAt,
	}

	groupUpdatedAt, err := pgTimestamptzToTime(row.GroupUpdatedAt) // Maps raw group update metric
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse group updated_at: %w", err)
	}

	// Clean conversion mapping of aggregated pgtype.UUID arrays down to Go uuid.UUID slices
	allowedIDPIDs := make([]uuid.UUID, len(row.AllowedIdpIds))
	for i, pgID := range row.AllowedIdpIds {
		allowedIDPIDs[i], _ = pgUUIDToUUID(pgID)
	}

	var defaultIDPID *uuid.UUID
	if row.DefaultIdpID.Valid {
		parsed, _ := pgUUIDToUUID(row.DefaultIdpID)
		defaultIDPID = &parsed
	}

	group := &model.ApplicationGroup{
		ID:                     groupID,
		TenantID:               tenantUUID,
		GroupName:              row.GroupName,
		IsEnabled:              row.GroupEnabled,
		IsSystem:               row.GroupSystem,
		RedirectURI:            row.RedirectUri,
		RedirectURIs:           row.RedirectUris,
		PostLogoutRedirectURIs: row.PostLogoutRedirectUris,
		FrontChannelLogoutURI:  valueOrEmpty(row.FrontChannelLogoutUri),
		BackChannelLogoutURI:   valueOrEmpty(row.BackChannelLogoutUri),
		AllowedScopes:          row.AllowedScopes,
		DefaultScopes:          row.DefaultScopes,
		AllowedAudiences:       row.AllowedAudiences,
		AllowedIDPIDs:          allowedIDPIDs,
		DefaultIDPID:           defaultIDPID,
		UpdatedAt:              groupUpdatedAt,
	}

	return app, profile, group, nil
}

// GetProfileByName resolves a shared protocol specification capability row using its template handle.
func (s *PostgresStorage) GetProfileByName(ctx context.Context, tenantUUID uuid.UUID, name string) (*model.ApplicationProfile, error) {
	row, err := s.queries.GetProfileByName(ctx, sqlcdb.GetProfileByNameParams{
		ProfileName: name,
		TenantUuid:  toPGUUID(tenantUUID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("application profile '%s' not found for tenant %s: %w", name, tenantUUID, port.ErrProfileNotFound)
		}
		return nil, fmt.Errorf("get profile by name: %w", err)
	}

	profileID, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("parse profile UUID: %w", err)
	}
	accessLifetime, err := pgIntervalToDuration(row.AccessTokenLifetime)
	if err != nil {
		return nil, fmt.Errorf("parse profile access interval: %w", err)
	}
	refreshLifetime, err := pgIntervalToDuration(row.RefreshTokenLifetime)
	if err != nil {
		return nil, fmt.Errorf("parse profile refresh interval: %w", err)
	}
	idTokenLifetime, err := pgIntervalToDuration(row.IDTokenLifetime)
	if err != nil {
		return nil, fmt.Errorf("parse profile id token interval: %w", err)
	}
	createdAt, err := pgTimestamptzToTime(row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse profile created_at: %w", err)
	}
	updatedAt, err := pgTimestamptzToTime(row.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse profile updated_at: %w", err)
	}

	// Convert row.GrantTypes string slice to []model.GrantType slice
	profileGrantTypes := make([]model.GrantType, len(row.GrantTypes))
	for i, gt := range row.GrantTypes {
		profileGrantTypes[i] = model.GrantType(gt)
	}

	// Convert row.ResponseTypes string slice to []model.ResponseType slice
	profileResponseTypes := make([]model.ResponseType, len(row.ResponseTypes))
	for i, rt := range row.ResponseTypes {
		profileResponseTypes[i] = model.ResponseType(rt)
	}

	return &model.ApplicationProfile{
		ID:                      profileID,
		TenantID:                tenantUUID,
		ProfileName:             row.ProfileName,
		IsEnabled:               row.IsEnabled,
		IsSystem:                row.IsSystem,
		TokenEndpointAuthMethod: model.TokenEndpointAuthMethod(row.TokenEndpointAuthMethod),
		GrantTypes:              profileGrantTypes,
		ResponseTypes:           profileResponseTypes,
		AccessTokenLifetime:     accessLifetime,
		RefreshTokenLifetime:    refreshLifetime,
		IDTokenLifetime:         idTokenLifetime,
		EnforceRTR:              row.EnforceRtr,
		RequirePKCE:             row.RequirePkce,
		SigningAlgorithm:        model.SignatureAlgorithm(row.SigningAlgorithm),
		CreatedAt:               createdAt,
		UpdatedAt:               updatedAt,
	}, nil
}

// GetGroupByName resolves a shared network routing configuration matrix row using its software blueprint handle.
func (s *PostgresStorage) GetGroupByName(ctx context.Context, tenantUUID uuid.UUID, name string) (*model.ApplicationGroup, error) {
	row, err := s.queries.GetGroupByName(ctx, sqlcdb.GetGroupByNameParams{
		GroupName:  name,
		TenantUuid: toPGUUID(tenantUUID), // Correctly converts domain uuid.UUID to pgtype.UUID
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("application group '%s' not found for tenant %s: %w", name, tenantUUID, port.ErrGroupNotFound)
		}
		return nil, fmt.Errorf("get group by name: %w", err)
	}

	groupID, err := pgUUIDToUUID(row.ID) // Converts pgtype.UUID back to domain uuid.UUID
	if err != nil {
		return nil, fmt.Errorf("parse group UUID: %w", err)
	}
	createdAt, err := pgTimestamptzToTime(row.CreatedAt) // Safe pgtype.Timestamptz parsing
	if err != nil {
		return nil, fmt.Errorf("parse group created_at: %w", err)
	}
	updatedAt, err := pgTimestamptzToTime(row.UpdatedAt) // Safe pgtype.Timestamptz parsing
	if err != nil {
		return nil, fmt.Errorf("parse group updated_at: %w", err)
	}

	allowedIDPIDs := make([]uuid.UUID, len(row.AllowedIdpIds))
	for i, pgID := range row.AllowedIdpIds {
		allowedIDPIDs[i], _ = pgUUIDToUUID(pgID)
	}

	var defaultIDPID *uuid.UUID
	if row.DefaultIdpID.Valid {
		parsed, _ := pgUUIDToUUID(row.DefaultIdpID)
		defaultIDPID = &parsed
	}

	return &model.ApplicationGroup{
		ID:                     groupID,
		TenantID:               tenantUUID,
		GroupName:              row.GroupName,
		IsEnabled:              row.IsEnabled,
		IsSystem:               row.IsSystem,
		RedirectURI:            row.RedirectUri,
		RedirectURIs:           row.RedirectUris,
		PostLogoutRedirectURIs: row.PostLogoutRedirectUris,
		FrontChannelLogoutURI:  valueOrEmpty(row.FrontChannelLogoutUri),
		BackChannelLogoutURI:   valueOrEmpty(row.BackChannelLogoutUri),
		AllowedScopes:          row.AllowedScopes,
		DefaultScopes:          row.DefaultScopes,
		AllowedAudiences:       row.AllowedAudiences,
		AllowedIDPIDs:          allowedIDPIDs,
		DefaultIDPID:           defaultIDPID,
		CreatedAt:              createdAt,
		UpdatedAt:              updatedAt,
	}, nil
}

// GetDynamicApplicationsSummary streams a performance-optimized list of dynamic applications
// populated with their active profile and group name tags for your Fleet Monitoring dashboard grid.
func (s *PostgresStorage) GetDynamicApplicationsSummary(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationSummary, error) {
	rows, err := s.queries.GetDynamicApplicationsSummary(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return nil, fmt.Errorf("storage: failed to execute dynamic summary query: %w", err)
	}

	var summaries []model.ApplicationSummary
	for _, row := range rows {
		appID, err := pgUUIDToUUID(row.ID)
		if err != nil {
			return nil, fmt.Errorf("storage: decode dynamic app uuid: %w", err)
		}
		profileID, err := pgUUIDToUUID(row.ProfileID)
		if err != nil {
			return nil, fmt.Errorf("storage: decode dynamic profile uuid: %w", err)
		}
		groupID, err := pgUUIDToUUID(row.GroupID)
		if err != nil {
			return nil, fmt.Errorf("storage: decode dynamic group uuid: %w", err)
		}

		createdAt, err := pgTimestamptzToTime(row.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("storage: convert dynamic created_at: %w", err)
		}
		updatedAt, err := pgTimestamptzToTime(row.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("storage: convert dynamic updated_at: %w", err)
		}
		lastUsedAt := pgTimestamptzToTimeOrZero(row.LastUsedAt)

		summaries = append(summaries, model.ApplicationSummary{
			ID:              appID,
			ClientID:        row.ClientID,
			ApplicationName: row.ApplicationName,
			IsEnabled:       row.IsEnabled,
			IsDynamic:       true,
			CreatedAt:       createdAt,
			UpdatedAt:       updatedAt,
			LastUsedAt:      lastUsedAt,
			ProfileID:       profileID,
			ProfileName:     row.ProfileName,
			GroupID:         groupID,
			GroupName:       row.GroupName,
		})
	}

	return summaries, nil
}

// GetStaticApplicationsSummary streams an administrative list of permanent integration rows
// for your dedicated Dashboard Onboarding configuration view page.
func (s *PostgresStorage) GetStaticApplicationsSummary(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationSummary, error) {
	rows, err := s.queries.GetStaticApplicationsSummary(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return nil, fmt.Errorf("storage: failed to execute static summary query: %w", err)
	}

	var summaries []model.ApplicationSummary
	for _, row := range rows {
		appID, err := pgUUIDToUUID(row.ID)
		if err != nil {
			return nil, fmt.Errorf("storage: decode static app uuid: %w", err)
		}
		profileID, err := pgUUIDToUUID(row.ProfileID)
		if err != nil {
			return nil, fmt.Errorf("storage: decode static profile uuid: %w", err)
		}
		groupID, err := pgUUIDToUUID(row.GroupID)
		if err != nil {
			return nil, fmt.Errorf("storage: decode static group uuid: %w", err)
		}

		createdAt, err := pgTimestamptzToTime(row.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("storage: convert static created_at: %w", err)
		}
		updatedAt, err := pgTimestamptzToTime(row.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("storage: convert static updated_at: %w", err)
		}
		lastUsedAt := pgTimestamptzToTimeOrZero(row.LastUsedAt)

		summaries = append(summaries, model.ApplicationSummary{
			ID:              appID,
			ClientID:        row.ClientID,
			ApplicationName: row.ApplicationName,
			IsEnabled:       row.IsEnabled,
			IsDynamic:       false,
			CreatedAt:       createdAt,
			UpdatedAt:       updatedAt,
			LastUsedAt:      lastUsedAt,
			ProfileID:       profileID,
			ProfileName:     row.ProfileName,
			GroupID:         groupID,
			GroupName:       row.GroupName,
		})
	}

	return summaries, nil
}

// UpdateApplicationProfile modifies execution token lifetimes and cryptographic settings.
func (s *PostgresStorage) UpdateApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error {
	// Map Go slice enums into explicit string slices for the driver
	grantTypes := make([]string, len(profile.GrantTypes))
	for i, gt := range profile.GrantTypes {
		grantTypes[i] = string(gt)
	}

	responseTypes := make([]string, len(profile.ResponseTypes))
	for i, rt := range profile.ResponseTypes {
		responseTypes[i] = string(rt)
	}

	// Calculate granular lifespans down to seconds for integer storage compatibility
	accessTokenSeconds := int32(profile.AccessTokenLifetime / time.Second)
	refreshTokenSeconds := int32(profile.RefreshTokenLifetime / time.Second)
	idTokenSeconds := int32(profile.IDTokenLifetime / time.Second)

	rows, err := s.queries.UpdateApplicationProfile(ctx, sqlcdb.UpdateApplicationProfileParams{
		ID:                      toPGUUID(profile.ID),
		ProfileName:             profile.ProfileName,
		IsEnabled:               profile.IsEnabled,
		TokenEndpointAuthMethod: string(profile.TokenEndpointAuthMethod),
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		AccessTokenLifetime:     accessTokenSeconds,
		RefreshTokenLifetime:    refreshTokenSeconds,
		IDTokenLifetime:         idTokenSeconds,
		EnforceRtr:              profile.EnforceRTR,
		RequirePkce:             profile.RequirePKCE,
		SigningAlgorithm:        string(profile.SigningAlgorithm),
		TenantUuid:              toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to execute application profile update: %w", mapConstraintViolation(err))
	}
	if rows == 0 {
		return port.ErrProfileNotFound
	}

	return nil
}

// UpdateApplication updates the metadata layout properties of a pre-existing
// application instance within a strict tenant authorization perimeter.
func (s *PostgresStorage) UpdateApplication(ctx context.Context, tenantUUID uuid.UUID, clientID string, app model.Application) error {
	// Execute your compiled named-parameter update block safely
	rows, err := s.queries.UpdateApplication(ctx, sqlcdb.UpdateApplicationParams{
		TenantUuid:      toPGUUID(tenantUUID), // Enforces structural tenant isolation walls
		ApplicationName: app.ApplicationName,
		IsEnabled:       app.IsEnabled,
		ProfileID:       toPGUUID(app.ProfileID),
		GroupID:         toPGUUID(app.GroupID),
		ClientID:        clientID,
	})
	if err != nil {
		return fmt.Errorf("storage: failed to update application metadata layout: %w", mapConstraintViolation(err))
	}
	if rows == 0 {
		return port.ErrApplicationNotFound
	}

	return nil
}

// UpdateApplicationGroup modifies top-level group settings, flushes historical identity provider
// bindings, and re-streams the updated whitelists inside a single atomic database transaction.
func (s *PostgresStorage) UpdateApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, group model.ApplicationGroup) error {
	// 1. Initialize a transaction context block to ensure strict relational safety
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to initiate group update transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Bind the transactional handle straight to your compiled query container
	txQueries := s.queries.WithTx(tx)

	var pgDefaultIDP pgtype.UUID
	if group.DefaultIDPID != nil {
		pgDefaultIDP = toPGUUID(*group.DefaultIDPID)
	}

	// 2. Mutate the base application group column row data using the true UPDATE query
	rows, err := txQueries.UpdateApplicationGroup(ctx, sqlcdb.UpdateApplicationGroupParams{
		ID:                     toPGUUID(group.ID),
		GroupName:              group.GroupName,
		IsEnabled:              group.IsEnabled,
		AllowedScopes:          group.AllowedScopes,
		DefaultScopes:          group.DefaultScopes,
		AllowedAudiences:       group.AllowedAudiences,
		DefaultIdpID:           pgDefaultIDP,
		RedirectUri:            group.RedirectURI,
		RedirectUris:           group.RedirectURIs,
		PostLogoutRedirectUris: group.PostLogoutRedirectURIs,
		FrontChannelLogoutUri:  &group.FrontChannelLogoutURI,
		BackChannelLogoutUri:   &group.BackChannelLogoutURI,
		TenantUuid:             toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to execute application group update query: %w", mapConstraintViolation(err))
	}
	if rows == 0 {
		return port.ErrGroupNotFound
	}

	// 3. Purge existing relationship matrix records to prevent unique key index conflicts
	pgGroupUUID := toPGUUID(group.ID)
	err = txQueries.ClearIdentityProvidersFromGroup(ctx, sqlcdb.ClearIdentityProvidersFromGroupParams{
		GroupID:    pgGroupUUID,
		TenantUuid: toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to clear historic group identity provider mappings: %w", err)
	}

	// 4. Batch Re-Inscription Phase: Stream the updated whitelist array into the join table
	if len(group.AllowedIDPIDs) > 0 {
		tenantID, err := txQueries.GetTenantIDByUUID(ctx, toPGUUID(tenantUUID))
		if err != nil {
			return fmt.Errorf("storage: failed to resolve tenant internal ID: %w", err)
		}

		batchEntries := make([]sqlcdb.BindIdentityProvidersToGroupParams, len(group.AllowedIDPIDs))
		for i, idpID := range group.AllowedIDPIDs {
			batchEntries[i] = sqlcdb.BindIdentityProvidersToGroupParams{
				GroupID:  pgGroupUUID,
				IdpID:    toPGUUID(idpID),
				TenantID: tenantID,
			}
		}

		// Stream structural join entries via the high-performance COPY pipeline
		_, err = txQueries.BindIdentityProvidersToGroup(ctx, batchEntries)
		if err != nil {
			return fmt.Errorf("storage: failed to re-stream updated identity provider bindings: %w", err)
		}
	}

	// 5. Commit all relational changes to disk atomically
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: update transaction commit phase rejected: %w", err)
	}

	return nil
}

// GetApplicationProfiles retrieves all standalone security policies for a tenant.
func (s *PostgresStorage) GetApplicationProfiles(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationProfile, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, profile_name, is_enabled, is_system, token_endpoint_auth_method, grant_types, response_types,
		       access_token_lifetime, refresh_token_lifetime, id_token_lifetime, enforce_rtr, require_pkce, signing_algorithm, updated_at
		FROM application_profiles
		WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = $1 LIMIT 1)
		ORDER BY profile_name ASC
	`, toPGUUID(tenantUUID))
	if err != nil {
		return nil, fmt.Errorf("storage: select application profiles: %w", err)
	}
	defer rows.Close()

	var list []model.ApplicationProfile
	for rows.Next() {
		var p model.ApplicationProfile
		var pgID pgtype.UUID
		var authMethod string
		var grantTypes, responseTypes []string
		var accessInterval, refreshInterval, idInterval pgtype.Interval
		var signingAlg string
		var updatedAt pgtype.Timestamptz

		if err := rows.Scan(&pgID, &p.ProfileName, &p.IsEnabled, &p.IsSystem, &authMethod, &grantTypes, &responseTypes,
			&accessInterval, &refreshInterval, &idInterval, &p.EnforceRTR, &p.RequirePKCE, &signingAlg, &updatedAt); err != nil {
			return nil, fmt.Errorf("storage: scan profile row: %w", err)
		}

		p.ID, _ = pgUUIDToUUID(pgID)
		p.TenantID = tenantUUID
		p.TokenEndpointAuthMethod = model.TokenEndpointAuthMethod(authMethod)
		p.AccessTokenLifetime, _ = pgIntervalToDuration(accessInterval)
		p.RefreshTokenLifetime, _ = pgIntervalToDuration(refreshInterval)
		p.IDTokenLifetime, _ = pgIntervalToDuration(idInterval)
		p.SigningAlgorithm = model.SignatureAlgorithm(signingAlg)
		p.UpdatedAt = pgTimestamptzToTimeOrZero(updatedAt)

		p.GrantTypes = make([]model.GrantType, len(grantTypes))
		for i, gt := range grantTypes {
			p.GrantTypes[i] = model.GrantType(gt)
		}
		p.ResponseTypes = make([]model.ResponseType, len(responseTypes))
		for i, rt := range responseTypes {
			p.ResponseTypes[i] = model.ResponseType(rt)
		}

		list = append(list, p)
	}
	return list, nil
}

// GetApplicationGroups retrieves all standalone routing / authorization groups for a tenant.
func (s *PostgresStorage) GetApplicationGroups(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationGroup, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, group_name, is_enabled, is_system, redirect_uri, redirect_uris, post_logout_redirect_uris,
		       front_channel_logout_uri, back_channel_logout_uri, allowed_scopes, default_scopes, allowed_audiences, default_idp_id, updated_at
		FROM application_groups
		WHERE tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = $1 LIMIT 1)
		ORDER BY group_name ASC
	`, toPGUUID(tenantUUID))
	if err != nil {
		return nil, fmt.Errorf("storage: select application groups: %w", err)
	}
	defer rows.Close()

	var list []model.ApplicationGroup
	for rows.Next() {
		var g model.ApplicationGroup
		var pgID pgtype.UUID
		var defaultIdpID pgtype.UUID
		var updatedAt pgtype.Timestamptz

		if err := rows.Scan(&pgID, &g.GroupName, &g.IsEnabled, &g.IsSystem, &g.RedirectURI, &g.RedirectURIs, &g.PostLogoutRedirectURIs,
			&g.FrontChannelLogoutURI, &g.BackChannelLogoutURI, &g.AllowedScopes, &g.DefaultScopes, &g.AllowedAudiences, &defaultIdpID, &updatedAt); err != nil {
			return nil, fmt.Errorf("storage: scan group row: %w", err)
		}

		g.ID, _ = pgUUIDToUUID(pgID)
		g.TenantID = tenantUUID
		g.UpdatedAt = pgTimestamptzToTimeOrZero(updatedAt)

		if defaultIdpID.Valid {
			parsed, _ := pgUUIDToUUID(defaultIdpID)
			g.DefaultIDPID = &parsed
		}

		// Load group IDP join relation array
		idpRows, err := s.pool.Query(ctx, "SELECT idp_id FROM application_group_idps WHERE group_id = $1", pgID)
		if err == nil {
			var idps []uuid.UUID
			for idpRows.Next() {
				var pgIDP pgtype.UUID
				if err := idpRows.Scan(&pgIDP); err == nil {
					parsed, _ := pgUUIDToUUID(pgIDP)
					idps = append(idps, parsed)
				}
			}
			idpRows.Close()
			g.AllowedIDPIDs = idps
		}

		list = append(list, g)
	}
	return list, nil
}

// GetApplicationProfileByID retrieves a single application profile policy.
func (s *PostgresStorage) GetApplicationProfileByID(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
	var p model.ApplicationProfile
	var pgID pgtype.UUID
	var authMethod string
	var grantTypes, responseTypes []string
	var accessInterval, refreshInterval, idInterval pgtype.Interval
	var signingAlg string
	var updatedAt pgtype.Timestamptz

	err := s.pool.QueryRow(ctx, `
		SELECT id, profile_name, is_enabled, is_system, token_endpoint_auth_method, grant_types, response_types,
		       access_token_lifetime, refresh_token_lifetime, id_token_lifetime, enforce_rtr, require_pkce, signing_algorithm, updated_at
		FROM application_profiles
		WHERE id = $1 AND tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = $2 LIMIT 1)
	`, toPGUUID(id), toPGUUID(tenantUUID)).Scan(&pgID, &p.ProfileName, &p.IsEnabled, &p.IsSystem, &authMethod, &grantTypes, &responseTypes,
		&accessInterval, &refreshInterval, &idInterval, &p.EnforceRTR, &p.RequirePKCE, &signingAlg, &updatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, port.ErrProfileNotFound
		}
		return nil, fmt.Errorf("storage: get profile by id: %w", err)
	}

	p.ID = id
	p.TenantID = tenantUUID
	p.TokenEndpointAuthMethod = model.TokenEndpointAuthMethod(authMethod)
	p.AccessTokenLifetime, _ = pgIntervalToDuration(accessInterval)
	p.RefreshTokenLifetime, _ = pgIntervalToDuration(refreshInterval)
	p.IDTokenLifetime, _ = pgIntervalToDuration(idInterval)
	p.SigningAlgorithm = model.SignatureAlgorithm(signingAlg)
	p.UpdatedAt = pgTimestamptzToTimeOrZero(updatedAt)

	p.GrantTypes = make([]model.GrantType, len(grantTypes))
	for i, gt := range grantTypes {
		p.GrantTypes[i] = model.GrantType(gt)
	}
	p.ResponseTypes = make([]model.ResponseType, len(responseTypes))
	for i, rt := range responseTypes {
		p.ResponseTypes[i] = model.ResponseType(rt)
	}

	return &p, nil
}

// GetApplicationGroupByID retrieves a single authorization group.
func (s *PostgresStorage) GetApplicationGroupByID(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error) {
	var g model.ApplicationGroup
	var pgID pgtype.UUID
	var defaultIdpID pgtype.UUID
	var updatedAt pgtype.Timestamptz

	err := s.pool.QueryRow(ctx, `
		SELECT id, group_name, is_enabled, is_system, redirect_uri, redirect_uris, post_logout_redirect_uris,
		       front_channel_logout_uri, back_channel_logout_uri, allowed_scopes, default_scopes, allowed_audiences, default_idp_id, updated_at
		FROM application_groups
		WHERE id = $1 AND tenant_id = (SELECT id FROM tenants WHERE tenant_uuid = $2 LIMIT 1)
	`, toPGUUID(id), toPGUUID(tenantUUID)).Scan(&pgID, &g.GroupName, &g.IsEnabled, &g.IsSystem, &g.RedirectURI, &g.RedirectURIs, &g.PostLogoutRedirectURIs,
		&g.FrontChannelLogoutURI, &g.BackChannelLogoutURI, &g.AllowedScopes, &g.DefaultScopes, &g.AllowedAudiences, &defaultIdpID, &updatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, port.ErrGroupNotFound
		}
		return nil, fmt.Errorf("storage: get group by id: %w", err)
	}

	g.ID = id
	g.TenantID = tenantUUID
	g.UpdatedAt = pgTimestamptzToTimeOrZero(updatedAt)

	if defaultIdpID.Valid {
		parsed, _ := pgUUIDToUUID(defaultIdpID)
		g.DefaultIDPID = &parsed
	}

	// Load group IDP join relation array
	idpRows, err := s.pool.Query(ctx, "SELECT idp_id FROM application_group_idps WHERE group_id = $1", pgID)
	if err == nil {
		var idps []uuid.UUID
		for idpRows.Next() {
			var pgIDP pgtype.UUID
			if err := idpRows.Scan(&pgIDP); err == nil {
				parsed, _ := pgUUIDToUUID(pgIDP)
				idps = append(idps, parsed)
			}
		}
		idpRows.Close()
		g.AllowedIDPIDs = idps
	}

	return &g, nil
}

// CreateApplicationProfile registers a central configuration profile blueprint template for a tenant.
func (s *PostgresStorage) CreateApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error {
	// Convert domain slices to native string slices for sqlc parameters
	grantTypes := make([]string, len(profile.GrantTypes))
	for i, gt := range profile.GrantTypes {
		grantTypes[i] = string(gt)
	}

	responseTypes := make([]string, len(profile.ResponseTypes))
	for i, rt := range profile.ResponseTypes {
		responseTypes[i] = string(rt)
	}

	// Maps exactly onto sqlcdb.CreateApplicationProfileParams generated fields
	err := s.queries.CreateApplicationProfile(ctx, sqlcdb.CreateApplicationProfileParams{
		ID:                      toPGUUID(profile.ID),
		ProfileName:             profile.ProfileName,
		IsEnabled:               profile.IsEnabled,
		IsSystem:                profile.IsSystem,
		TokenEndpointAuthMethod: string(profile.TokenEndpointAuthMethod),
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		AccessTokenLifetime:     int32(profile.AccessTokenLifetime / time.Second),
		IDTokenLifetime:         int32(profile.IDTokenLifetime / time.Second),
		RefreshTokenLifetime:    int32(profile.RefreshTokenLifetime / time.Second),
		EnforceRtr:              profile.EnforceRTR,
		RequirePkce:             profile.RequirePKCE,
		SigningAlgorithm:        string(profile.SigningAlgorithm),
		TenantUuid:              toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to create application profile: %w", mapConstraintViolation(err))
	}
	return nil
}

// CreateApplicationGroup registers an independent authorization group parameter constraint boundary block.
func (s *PostgresStorage) CreateApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, group model.ApplicationGroup) error {
	// 1. Initialize a transactional context block to guarantee strict relational safety [fail-secure]
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to initiate group creation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // Safe implicit rollback guard loop if an operation panics

	// Bind the transactional handles straight to your compiled query container
	txQueries := s.queries.WithTx(tx)

	var pgDefaultIDPID pgtype.UUID
	if group.DefaultIDPID != nil {
		pgDefaultIDPID = toPGUUID(*group.DefaultIDPID)
	}

	// 2. Provision the parent row record inside the core groups table
	err = txQueries.CreateApplicationGroup(ctx, sqlcdb.CreateApplicationGroupParams{
		ID:                     toPGUUID(group.ID),
		GroupName:              group.GroupName,
		IsEnabled:              group.IsEnabled,
		IsSystem:               group.IsSystem,
		AllowedScopes:          group.AllowedScopes,
		DefaultScopes:          group.DefaultScopes,
		AllowedAudiences:       group.AllowedAudiences,
		DefaultIdpID:           pgDefaultIDPID,
		RedirectUri:            group.RedirectURI,
		RedirectUris:           group.RedirectURIs,
		PostLogoutRedirectUris: group.PostLogoutRedirectURIs,
		FrontChannelLogoutUri:  &group.FrontChannelLogoutURI,
		BackChannelLogoutUri:   &group.BackChannelLogoutURI,
		TenantUuid:             toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to create application group: %w", mapConstraintViolation(err))
	}

	// 3. Conditional Batch Step: Only stream join entries if whitelisted providers are specified
	if len(group.AllowedIDPIDs) > 0 {
		tenantID, err := txQueries.GetTenantIDByUUID(ctx, toPGUUID(tenantUUID))
		if err != nil {
			return fmt.Errorf("storage: failed to resolve tenant internal ID: %w", err)
		}

		// Map our type-safe Go domain slices into the SQLC-generated COPY layout schema matrix
		batchEntries := make([]sqlcdb.BindIdentityProvidersToGroupParams, len(group.AllowedIDPIDs))

		pgGroupUUID := toPGUUID(group.ID)

		for i, idpID := range group.AllowedIDPIDs {
			batchEntries[i] = sqlcdb.BindIdentityProvidersToGroupParams{
				GroupID:  pgGroupUUID,
				IdpID:    toPGUUID(idpID),
				TenantID: tenantID,
			}
		}

		// Execute ultra-fast streaming injection over the native PostgreSQL COPY protocol [O(1) insertion pass]
		_, err = txQueries.BindIdentityProvidersToGroup(ctx, batchEntries)
		if err != nil {
			return fmt.Errorf("storage: failed to stream mapping indices into permission join matrix: %w", err)
		}
	}

	// 4. Lock and commit all mutations down to disk atomically
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: transaction serialization lock commit phase rejected: %w", err)
	}

	return nil
}

// CreateApplication provisions an independent application mapping instance under the specific tenant.
func (s *PostgresStorage) CreateApplication(ctx context.Context, tenantUUID uuid.UUID, app model.Application) error {
	// Maps exactly onto sqlcdb.CreateApplicationParams generated fields
	err := s.queries.CreateApplication(ctx, sqlcdb.CreateApplicationParams{
		ID:               toPGUUID(app.ID),
		ProfileID:        toPGUUID(app.ProfileID),
		GroupID:          toPGUUID(app.GroupID),
		ClientID:         app.ClientID,
		ClientSecretHash: app.ClientSecretHash,
		ApplicationName:  app.ApplicationName,
		IsEnabled:        app.IsEnabled,
		IsSystem:         app.IsSystem,
		TenantUuid:       toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to create application record: %w", mapConstraintViolation(err))
	}
	return nil
}

// DeleteApplication drops a core client application node completely from the database namespace.
func (s *PostgresStorage) DeleteApplication(ctx context.Context, tenantUUID uuid.UUID, clientID string) error {
	// Maps exactly onto sqlcdb.DeleteApplicationParams generated fields
	rows, err := s.queries.DeleteApplication(ctx, sqlcdb.DeleteApplicationParams{
		ClientID:   clientID,
		TenantUuid: toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to remove application record: %w", err)
	}
	if rows == 0 {
		return port.ErrApplicationNotFound
	}
	return nil
}

// summariesFromRows maps the shared application usage projection onto the domain summary model.
func summariesFromRows[T any](rows []T, project func(T) model.ApplicationSummary) []model.ApplicationSummary {
	summaries := make([]model.ApplicationSummary, 0, len(rows))
	for _, row := range rows {
		summaries = append(summaries, project(row))
	}
	return summaries
}

// GetApplicationsByGroup lists the applications bound to one authorization group.
func (s *PostgresStorage) GetApplicationsByGroup(ctx context.Context, tenantUUID uuid.UUID, groupID uuid.UUID) ([]model.ApplicationSummary, error) {
	rows, err := s.queries.GetApplicationsByGroup(ctx, sqlcdb.GetApplicationsByGroupParams{
		TenantUuid: toPGUUID(tenantUUID),
		GroupID:    toPGUUID(groupID),
	})
	if err != nil {
		return nil, fmt.Errorf("storage: failed to list applications by group: %w", err)
	}
	return summariesFromRows(rows, func(r sqlcdb.GetApplicationsByGroupRow) model.ApplicationSummary {
		return applicationSummary(r.ID, r.ProfileID, r.GroupID, r.ClientID, r.ApplicationName, r.ProfileName, r.GroupName, r.IsEnabled, r.IsDynamic, r.CreatedAt, r.UpdatedAt, r.LastUsedAt)
	}), nil
}

// GetApplicationsByProfile lists the applications bound to one security profile.
func (s *PostgresStorage) GetApplicationsByProfile(ctx context.Context, tenantUUID uuid.UUID, profileID uuid.UUID) ([]model.ApplicationSummary, error) {
	rows, err := s.queries.GetApplicationsByProfile(ctx, sqlcdb.GetApplicationsByProfileParams{
		TenantUuid: toPGUUID(tenantUUID),
		ProfileID:  toPGUUID(profileID),
	})
	if err != nil {
		return nil, fmt.Errorf("storage: failed to list applications by profile: %w", err)
	}
	return summariesFromRows(rows, func(r sqlcdb.GetApplicationsByProfileRow) model.ApplicationSummary {
		return applicationSummary(r.ID, r.ProfileID, r.GroupID, r.ClientID, r.ApplicationName, r.ProfileName, r.GroupName, r.IsEnabled, r.IsDynamic, r.CreatedAt, r.UpdatedAt, r.LastUsedAt)
	}), nil
}

func applicationSummary(id, profileID, groupID pgtype.UUID, clientID, appName, profileName, groupName string, enabled, dynamic bool, created, updated, lastUsed pgtype.Timestamptz) model.ApplicationSummary {
	appUUID, _ := pgUUIDToUUID(id)
	profileUUID, _ := pgUUIDToUUID(profileID)
	groupUUID, _ := pgUUIDToUUID(groupID)
	return model.ApplicationSummary{
		ID:              appUUID,
		ClientID:        clientID,
		ApplicationName: appName,
		IsEnabled:       enabled,
		IsDynamic:       dynamic,
		CreatedAt:       pgTimestamptzToTimeOrZero(created),
		UpdatedAt:       pgTimestamptzToTimeOrZero(updated),
		LastUsedAt:      pgTimestamptzToTimeOrZero(lastUsed),
		ProfileID:       profileUUID,
		ProfileName:     profileName,
		GroupID:         groupUUID,
		GroupName:       groupName,
	}
}

// DeleteApplicationGroup removes a non-system group. Applications still bound to it make the database
// reject the delete through the ON DELETE RESTRICT foreign key, which is reported as port.ErrInUse.
func (s *PostgresStorage) DeleteApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) error {
	rows, err := s.queries.DeleteApplicationGroup(ctx, sqlcdb.DeleteApplicationGroupParams{TenantUuid: toPGUUID(tenantUUID), ID: toPGUUID(id)})
	if err != nil {
		return mapReferenceViolation(err, "group")
	}
	if rows == 0 {
		return port.ErrGroupNotFound
	}
	return nil
}

// DeleteApplicationGroupWithApplications removes a group by name and every application bound to it in one
// transaction, whatever the system flag of the group. A group that does not exist is not an error.
func (s *PostgresStorage) DeleteApplicationGroupWithApplications(ctx context.Context, tenantUUID uuid.UUID, groupName string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to initiate group removal transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	txQueries := s.queries.WithTx(tx)
	if err := txQueries.DeleteApplicationsOfGroupByName(ctx, sqlcdb.DeleteApplicationsOfGroupByNameParams{
		TenantUuid: toPGUUID(tenantUUID), GroupName: groupName,
	}); err != nil {
		return fmt.Errorf("storage: failed to remove the applications of group %s: %w", groupName, err)
	}
	if err := txQueries.DeleteApplicationGroupByName(ctx, sqlcdb.DeleteApplicationGroupByNameParams{
		TenantUuid: toPGUUID(tenantUUID), GroupName: groupName,
	}); err != nil {
		return fmt.Errorf("storage: failed to remove group %s: %w", groupName, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: failed to commit group removal: %w", err)
	}
	return nil
}

// DeleteApplicationProfile removes a non-system profile with the same in-use protection as groups.
func (s *PostgresStorage) DeleteApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) error {
	rows, err := s.queries.DeleteApplicationProfile(ctx, sqlcdb.DeleteApplicationProfileParams{TenantUuid: toPGUUID(tenantUUID), ID: toPGUUID(id)})
	if err != nil {
		return mapReferenceViolation(err, "profile")
	}
	if rows == 0 {
		return port.ErrProfileNotFound
	}
	return nil
}

// mapConstraintViolation names what a constraint of the application tables protects, so that callers can tell a taken name
// from a missing profile or group without reading the text of the error: a taken client ID, group name or profile name is
// port.ErrAlreadyExists; an application that points at a profile or group the tenant does not have is
// port.ErrProfileNotFound or port.ErrGroupNotFound. Any other error is returned as it is.
func mapConstraintViolation(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch {
	case pgErr.Code == "23505":
		return fmt.Errorf("%s: %w", pgErr.ConstraintName, port.ErrAlreadyExists)
	case pgErr.Code == "23503" && pgErr.ConstraintName == "fk_app_profile_tenant":
		return fmt.Errorf("%s: %w", pgErr.ConstraintName, port.ErrProfileNotFound)
	case pgErr.Code == "23503" && pgErr.ConstraintName == "fk_app_group_tenant":
		return fmt.Errorf("%s: %w", pgErr.ConstraintName, port.ErrGroupNotFound)
	}
	return err
}

// mapReferenceViolation translates a PostgreSQL referential integrity violation into port.ErrInUse. A foreign key
// declared ON DELETE RESTRICT reports SQLSTATE 23001 (restrict_violation), while a plain NO ACTION key reports
// 23503 (foreign_key_violation); both mean that another row still references the object.
func mapReferenceViolation(err error, kind string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23001" || pgErr.Code == "23503") {
		return fmt.Errorf("storage: %s is still referenced: %w", kind, port.ErrInUse)
	}
	return fmt.Errorf("storage: failed to delete %s: %w", kind, err)
}
