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
	"github.com/jackc/pgx/v5/pgtype"
)

// SaveAuthSession registers transient authorization states using type-safe queries.
func (s *PostgresStorage) SaveAuthSession(ctx context.Context, session model.AuthorizationCodeSession) error {
	var parsedIDPUUID pgtype.UUID
	if session.IdentityProviderID != uuid.Nil {
		parsedIDPUUID = toPGUUID(session.IdentityProviderID)
	}

	err := s.queries.SaveAuthSession(ctx, sqlcdb.SaveAuthSessionParams{
		Code:                  session.Code,
		ClientID:              session.ClientID,
		Subject:               session.Subject,
		CodeChallenge:         session.CodeChallenge,
		ChallengeMethod:       session.ChallengeMethod,
		RedirectUri:           session.RedirectURI,
		Scopes:                session.Scopes,
		ExpiresAt:             toPGTimestamptz(session.ExpiresAt),
		SessionID:             session.SessionID,
		State:                 session.State,
		Nonce:                 session.Nonce,
		AcrValues:             session.ACRValues,
		IdentityProviderID:    parsedIDPUUID,
		IdentityProviderAlias: stringPtr(session.IdentityProviderAlias),
		TenantUuid:            toPGUUID(session.TenantID),
	})
	if err != nil {
		return fmt.Errorf("save auth session: %w", err)
	}
	return nil
}

// GetAndConsumeAuthSession executes an atomic single-trip read-and-delete operation.
func (s *PostgresStorage) GetAndConsumeAuthSession(ctx context.Context, tenantID uuid.UUID, code string) (*model.AuthorizationCodeSession, error) {
	row, err := s.queries.ConsumeAuthSession(ctx, sqlcdb.ConsumeAuthSessionParams{
		TenantUuid: toPGUUID(tenantID),
		Code:       code,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("session %s for tenant %s: %w", code, tenantID, port.ErrSessionNotFound)
		}
		return nil, fmt.Errorf("consume auth session: %w", err)
	}

	expiresAt, err := pgTimestamptzToTime(row.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("consume auth session: %w", err)
	}

	var localIDPUUID uuid.UUID
	var partitionID int64
	if row.IdentityProviderID.Valid {
		localIDPUUID, _ = pgUUIDToUUID(row.IdentityProviderID)
		if idp, err := s.queries.GetIdentityProviderByUUID(ctx, sqlcdb.GetIdentityProviderByUUIDParams{
			TenantUuid: toPGUUID(tenantID),
			IdpUuid:    row.IdentityProviderID,
		}); err == nil {
			partitionID = idp.PartitionID
		}
	}

	return &model.AuthorizationCodeSession{
		Code:                  row.Code,
		TenantID:              tenantID,
		PartitionID:           partitionID,
		ClientID:              row.ClientID,
		Subject:               row.Subject,
		CodeChallenge:         row.CodeChallenge,
		ChallengeMethod:       row.ChallengeMethod,
		RedirectURI:           row.RedirectUri,
		Scopes:                row.Scopes,
		ExpiresAt:             expiresAt,
		SessionID:             row.SessionID,
		State:                 row.State,
		Nonce:                 row.Nonce,
		ACRValues:             row.AcrValues,
		IdentityProviderID:    localIDPUUID,
		IdentityProviderAlias: valueOrEmpty(row.IdentityProviderAlias),
		IdentityProviderType:  row.IdentityProviderType,
	}, nil
}

func (s *PostgresStorage) SaveInteractionSession(ctx context.Context, session model.InteractionSession) error {
	err := s.queries.SaveInteractionSession(ctx, sqlcdb.SaveInteractionSessionParams{
		TenantUuid:          toPGUUID(session.TenantID), // $1: Automatically typed by sqlc!
		ID:                  toPGUUID(session.ID),       // $2: Maps safely to pgtype.UUID
		ClientID:            session.ClientID,
		RedirectUri:         session.RedirectURI,
		CodeChallenge:       session.CodeChallenge,
		CodeChallengeMethod: session.ChallengeMethod,
		IdpHint:             stringPtr(session.IDPHint),
		ExpiresAt:           toPGTimestamptz(session.ExpiresAt),
		State:               session.State,
		Nonce:               session.Nonce,
		AcrValues:           session.ACRValues,
		PartitionID:         session.PartitionID,
		SessionID:           optionalPGUUID(session.SessionID),
	})
	if err != nil {
		return fmt.Errorf("save interaction session: %w", err)
	}
	return nil
}

func (s *PostgresStorage) GetAndConsumeInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error) {
	// FIXED: Single-trip atomic consumption mapping
	row, err := s.queries.ConsumeInteractionSession(ctx, sqlcdb.ConsumeInteractionSessionParams{
		TenantUuid: toPGUUID(tenantID),
		ID:         toPGUUID(id),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("interaction session %s not found: %w", id, port.ErrInteractionSessionNotFound)
		}
		return nil, fmt.Errorf("get and consume interaction session: %w", err)
	}

	parsedTenantID, err := pgUUIDToUUID(row.TenantUuid)
	if err != nil {
		return nil, fmt.Errorf("parse tenant UUID: %w", err)
	}
	parsedExpiresAt, err := pgTimestamptzToTime(row.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("parse expires_at: %w", err)
	}
	parsedID, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("parse interaction session UUID: %w", err)
	}

	return &model.InteractionSession{
		ID:              parsedID,
		TenantID:        parsedTenantID,
		ClientID:        row.ClientID,
		RedirectURI:     row.RedirectUri,
		CodeChallenge:   row.CodeChallenge,
		ChallengeMethod: row.CodeChallengeMethod,
		IDPHint:         valueOrEmpty(row.IdpHint),
		ExpiresAt:       parsedExpiresAt,
		State:           row.State,
		Nonce:           row.Nonce,
		ACRValues:       row.AcrValues,
		PartitionID:     row.PartitionID,
		SessionID:       optionalUUID(row.SessionID),
	}, nil
}

func (s *PostgresStorage) GetInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error) {
	// FIXED: Type-safe read path
	row, err := s.queries.GetInteractionSession(ctx, sqlcdb.GetInteractionSessionParams{
		TenantUuid: toPGUUID(tenantID),
		ID:         toPGUUID(id),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("interaction session %s not found: %w", id, port.ErrInteractionSessionNotFound)
		}
		return nil, fmt.Errorf("get interaction session: %w", err)
	}

	parsedTenantID, err := pgUUIDToUUID(row.TenantUuid)
	if err != nil {
		return nil, fmt.Errorf("parse tenant UUID: %w", err)
	}
	parsedExpiresAt, err := pgTimestamptzToTime(row.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("parse expires_at: %w", err)
	}
	parsedID, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("parse interaction session UUID: %w", err)
	}

	return &model.InteractionSession{
		ID:              parsedID,
		TenantID:        parsedTenantID,
		ClientID:        row.ClientID,
		RedirectURI:     row.RedirectUri,
		CodeChallenge:   row.CodeChallenge,
		ChallengeMethod: row.CodeChallengeMethod,
		IDPHint:         valueOrEmpty(row.IdpHint),
		ExpiresAt:       parsedExpiresAt,
		State:           row.State,
		Nonce:           row.Nonce,
		ACRValues:       row.AcrValues,
		PartitionID:     row.PartitionID,
		SessionID:       optionalUUID(row.SessionID),
	}, nil
}

// RevokeToken registers an access or refresh token identifier in the central blacklist ledger.
// It accepts the authoritative expiration timestamp directly from the domain use case layer.
func (s *PostgresStorage) RevokeToken(ctx context.Context, tokenID string, expiresAt time.Time) error {
	err := s.queries.RevokeToken(ctx, sqlcdb.RevokeTokenParams{
		TokenID:   tokenID,
		ExpiresAt: toPGTimestamptz(expiresAt.UTC()), // Normalize to UTC at the infrastructure perimeter boundary
	})
	if err != nil {
		return fmt.Errorf("storage: failed to blacklist token identifier: %w", err)
	}

	return nil
}

// IsTokenRevoked interrogates the relational data blacklist to verify if an
// incoming cryptographic access or refresh handle has been administratively canceled.
func (s *PostgresStorage) IsTokenRevoked(ctx context.Context, tokenID string) (bool, error) {
	isRevoked, err := s.queries.IsTokenRevoked(ctx, tokenID)
	if err != nil {
		return false, fmt.Errorf("storage: check token revocation failed: %w", err)
	}

	return isRevoked, nil
}

// RecordClientSessionLink appends an idempotent link record mapping an active browser single-sign-on
// session directly to an authorized client application footprint inside the database backend.
func (s *PostgresStorage) RecordClientSessionLink(ctx context.Context, tenantID uuid.UUID, sessionID string, clientID string, associatedAt time.Time) error {
	return s.queries.RecordClientSessionLink(ctx, sqlcdb.RecordClientSessionLinkParams{
		TenantID:     toPGUUID(tenantID),
		SessionID:    sessionID,
		ClientID:     clientID,
		AssociatedAt: toPGTimestamptz(associatedAt),
	})
}

// GetApplicationsLogoutContextBySession queries your relational database layout using an active session ID
// to extract only the target application nodes and logout destinations utilized during that specific browser lifecycle.
func (s *PostgresStorage) GetApplicationsLogoutContextBySession(ctx context.Context, tenantUUID uuid.UUID, sessionID string) ([]model.Application, error) {
	// 1. Fire the optimized CTE select query statement against the persistent table layout
	rows, err := s.queries.GetApplicationsLogoutContextBySession(ctx, sqlcdb.GetApplicationsLogoutContextBySessionParams{
		SessionID:  sessionID,
		TenantUuid: toPGUUID(tenantUUID),
	})
	if err != nil {
		return nil, err
	}

	// 2. Hydrate the driver row payloads back into standard, un-annotated pure domain model entity objects
	domainApplications := make([]model.Application, 0, len(rows))
	for _, row := range rows {
		// Parse structured raw byte string sequences back into google/uuid properties safely
		parsedAppUUID, err := uuid.Parse(row.ID.String())
		if err != nil {
			continue
		}

		parsedProfileUUID, err := uuid.Parse(row.ProfileID.String())
		if err != nil {
			continue
		}

		parsedGroupUUID, err := uuid.Parse(row.GroupID.String())
		if err != nil {
			continue
		}

		var frontChannelURI, backChannelURI string
		if row.FrontChannelLogoutUri != nil {
			frontChannelURI = *row.FrontChannelLogoutUri
		}
		if row.BackChannelLogoutUri != nil {
			backChannelURI = *row.BackChannelLogoutUri
		}

		app := model.Application{
			ID:                    parsedAppUUID,
			TenantID:              tenantUUID,
			ProfileID:             parsedProfileUUID,
			GroupID:               parsedGroupUUID,
			ApplicationName:       row.ApplicationName,
			IsEnabled:             row.IsEnabled,
			ClientID:              row.ClientID,
			ClientSecretHash:      row.ClientSecretHash,
			IsDynamic:             row.IsDynamic,
			CreatedAt:             row.CreatedAt.Time,
			UpdatedAt:             row.UpdatedAt.Time,
			LastUsedAt:            row.LastUsedAt.Time,
			FrontChannelLogoutURI: frontChannelURI, // Maps joined tracking values straight onto transient domain containers
			BackChannelLogoutURI:  backChannelURI,
			SigningAlgorithm:      model.SignatureAlgorithm(row.SigningAlgorithm),
		}

		domainApplications = append(domainApplications, app)
	}

	return domainApplications, nil
}

// PruneExpiredTokens clears out stale cache partitions across all operational session tables.
// Invoked dynamically by the centralized background worker on 15-minute ticks to maintain
// efficient index traversal speeds across hot token verification paths.
func (s *PostgresStorage) PruneExpiredTokens(ctx context.Context) error {
	// 1. Prune expired revoked tokens
	if err := s.queries.PruneExpiredRevokedTokens(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune expired revoked tokens: %w", err)
	}

	// 2. Prune stale authorization sessions
	if err := s.queries.PruneExpiredAuthSessions(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune stale auth sessions: %w", err)
	}

	// 3. Prune orphan client sessions records
	// Must run immediately after PruneExpiredAuthSessions so it can accurately calculate
	// which session_ids no longer exist within the live parent authorization session tables.
	if err := s.queries.PruneClientSessionsByExpiry(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune orphaned client sessions links: %w", err)
	}

	// 4. Prune expired interaction sessions
	if err := s.queries.PruneExpiredInteractionSessions(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune expired interaction sessions: %w", err)
	}

	// 5. Prune expired PAR sessions
	if err := s.queries.PruneExpiredPushedAuthRequests(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune expired pushed auth requests: %w", err)
	}

	// 6. Prune expired DPoP proofs
	if err := s.queries.PruneExpiredDPoPProofs(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune expired dpop proofs: %w", err)
	}

	// 7. Prune browser sessions past their absolute or idle deadline
	if err := s.queries.PruneExpiredSSOSessions(ctx); err != nil {
		return fmt.Errorf("storage: failed to prune expired sso sessions: %w", err)
	}

	return nil
}

func (s *PostgresStorage) SavePAR(ctx context.Context, req model.PushedAuthorizationRequest) error {
	// FIXED: Fully aligned with the sqlc v1.31.1 generated naming parameters struct
	err := s.queries.SavePAR(ctx, sqlcdb.SavePARParams{
		RequestUri:          req.RequestURI,
		ClientID:            req.ClientID,
		RedirectUri:         req.RedirectURI,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.ChallengeMethod,
		Scopes:              req.Scopes,
		State:               req.State,
		Nonce:               req.Nonce,
		IdpHint:             req.IDPHint,
		AcrValues:           req.ACRValues,
		ExpiresAt:           toPGTimestamptz(req.ExpiresAt),
		TenantUuid:          toPGUUID(req.TenantID), // Bound cleanly to the TenantUuid field slot
	})
	if err != nil {
		return fmt.Errorf("save pushed authorization request: %w", err)
	}
	return nil
}

func (s *PostgresStorage) GetAndConsumePAR(ctx context.Context, tenantID uuid.UUID, requestURI string) (*model.PushedAuthorizationRequest, error) {
	row, err := s.queries.ConsumePAR(ctx, sqlcdb.ConsumePARParams{
		TenantUuid: toPGUUID(tenantID),
		RequestUri: requestURI,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("pushed authorization request %s not found: %w", requestURI, port.ErrSessionNotFound)
		}
		return nil, fmt.Errorf("get and consume pushed authorization request: %w", err)
	}

	expiresAt, err := pgTimestamptzToTime(row.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("parse PAR expires_at: %w", err)
	}

	return &model.PushedAuthorizationRequest{
		RequestURI:      row.RequestUri,
		TenantID:        tenantID,
		ClientID:        row.ClientID,
		RedirectURI:     row.RedirectUri,
		CodeChallenge:   row.CodeChallenge,
		ChallengeMethod: row.CodeChallengeMethod,
		Scopes:          row.Scopes,
		State:           row.State,
		Nonce:           row.Nonce,
		IDPHint:         row.IdpHint,
		ACRValues:       row.AcrValues,
		ExpiresAt:       expiresAt,
	}, nil
}

// ConsumeDPoPProof records the jti of a DPoP proof and reports whether this call did it; a live record of the same jti
// means the proof is a replay.
func (s *PostgresStorage) ConsumeDPoPProof(ctx context.Context, jti string, expiresAt time.Time) (bool, error) {
	rows, err := s.queries.ConsumeDPoPProof(ctx, sqlcdb.ConsumeDPoPProofParams{
		Jti:       jti,
		ExpiresAt: toPGTimestamptz(expiresAt),
	})
	if err != nil {
		return false, fmt.Errorf("storage: failed to record the DPoP proof: %w", err)
	}
	return rows == 1, nil
}

// RevokeSession terminates active authorization code and refresh token sessions
// by passing tracking parameters straight through your safe generated sqlc queries.
func (s *PostgresStorage) RevokeSession(ctx context.Context, tenantID uuid.UUID, subject string, clientID string) error {
	// 1. Initialize a transaction block to ensure atomic execution passes
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("revoke session: failed to initiate database transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// 2. Bind the transactional handle straight to your type-safe query container
	txQueries := s.queries.WithTx(tx)

	pgTenantID := toPGUUID(tenantID)

	// 3. Fire the type-safe generated auth session deletion query
	err = txQueries.RevokeSession(ctx, sqlcdb.RevokeSessionParams{
		TenantUuid: pgTenantID,
		Subject:    subject,
		ClientID:   clientID,
	})
	if err != nil {
		return fmt.Errorf("revoke session: failed to execute auth session clear: %w", err)
	}

	// 4. Fire the type-safe generated refresh token family deletion query
	err = txQueries.RevokeRefreshTokens(ctx, sqlcdb.RevokeRefreshTokensParams{
		TenantUuid: pgTenantID,
		Subject:    subject,
		ClientID:   clientID,
	})
	if err != nil {
		return fmt.Errorf("revoke session: failed to execute refresh token clear: %w", err)
	}

	// 5. Commit everything safely down to the database catalog
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("revoke session: failed to commit transaction state changes: %w", err)
	}

	return nil
}

// PurgeTenantSessionsAndTokens performs a cascading atomic wipe of all active user tokens and sessions for a tenant.
func (s *PostgresStorage) PurgeTenantSessionsAndTokens(ctx context.Context, tenantID uuid.UUID) error {
	// 1. Initialize a transaction block to ensure atomic deletion safety across schemas
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("purge tenant session data: failed to initiate database transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// 2. Bind the transactional handle straight to your type-safe query container
	txQueries := s.queries.WithTx(tx)
	pgTenantID := toPGUUID(tenantID)

	// 3. Fire the type-safe generated authorization code session purge query
	if err = txQueries.PurgeAuthSessionsByTenant(ctx, pgTenantID); err != nil {
		return fmt.Errorf("purge tenant session data: failed to clear auth sessions cache: %w", err)
	}

	// 4. Fire the type-safe generated refresh token family tree purge query
	if err = txQueries.PurgeRefreshTokensByTenant(ctx, pgTenantID); err != nil {
		return fmt.Errorf("purge tenant session data: failed to clear refresh token chains: %w", err)
	}

	// 5. Browser sign-in sessions: deactivating a tenant ends every one of them
	if err = txQueries.PurgeSSOSessionsByTenant(ctx, pgTenantID); err != nil {
		return fmt.Errorf("purge tenant session data: failed to clear sso sessions: %w", err)
	}

	// 6. Commit everything safely down to the database catalog to lock in modifications
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("purge tenant session data: failed to commit transaction state updates: %w", err)
	}

	return nil
}
