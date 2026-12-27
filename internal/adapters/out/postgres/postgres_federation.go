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

// SaveFederatedSession handles the secure persistence or mutation of an upstream session state securely [5.7]
func (s *PostgresStorage) SaveFederatedSession(ctx context.Context, session model.FederatedSession) error {
	err := s.queries.SaveFederatedSession(ctx, sqlcdb.SaveFederatedSessionParams{
		ID:                   toPGUUID(session.ID),
		PartitionID:          session.PartitionID,
		SessionID:            session.SessionID,
		IdentityProviderID:   toPGUUID(session.IdentityProviderID),
		UpstreamSubject:      session.UpstreamSubject,
		UpstreamAccessToken:  session.UpstreamAccessToken,
		UpstreamIDToken:      session.UpstreamIDToken,
		UpstreamRefreshToken: session.UpstreamRefreshToken,
		CreatedAt:            toPGTimestamptz(session.CreatedAt),
		ExpiresAt:            toPGTimestamptz(session.ExpiresAt),
		TenantUuid:           toPGUUID(session.TenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to execute sqlc save federated session: %w", err)
	}
	return nil
}

// GetFederatedSessionByLocalSessionID retrieves upstream tokens using our native tracking session reference [7.3]
func (s *PostgresStorage) GetFederatedSessionByLocalSessionID(
	ctx context.Context,
	tenantUUID uuid.UUID,
	partitionID int64,
	sessionID string,
) (*model.FederatedSession, error) {
	row, err := s.queries.GetFederatedSessionByLocalSessionID(ctx, sqlcdb.GetFederatedSessionByLocalSessionIDParams{
		PartitionID: partitionID,
		SessionID:   sessionID,
		TenantUuid:  toPGUUID(tenantUUID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("storage: federated tracking session not found: %w", port.ErrSessionNotFound)
		}
		return nil, fmt.Errorf("storage: lookup failed by local session identifier: %w", err)
	}

	return toDomainFederatedSession(row, tenantUUID), nil
}

// FindFederatedSessionByUpstreamSubject locates a mapping record for incoming upstream Back-Channel SLO webhooks [7.2]
func (s *PostgresStorage) FindFederatedSessionByUpstreamSubject(
	ctx context.Context,
	tenantUUID uuid.UUID,
	idpID uuid.UUID,
	upstreamSub string,
) (*model.FederatedSession, error) {
	row, err := s.queries.FindFederatedSessionByUpstreamSubject(ctx, sqlcdb.FindFederatedSessionByUpstreamSubjectParams{
		IdentityProviderID: toPGUUID(idpID),
		UpstreamSubject:    upstreamSub,
		TenantUuid:         toPGUUID(tenantUUID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("storage: federated tracking context unresolvable: %w", port.ErrSessionNotFound)
		}
		return nil, fmt.Errorf("storage: lookup failed by upstream provider criteria: %w", err)
	}

	return toDomainFederatedSession(row, tenantUUID), nil
}

// DeleteFederatedSession explicitly purges a single federated mapping layer during targeted single-logouts [7.1]
func (s *PostgresStorage) DeleteFederatedSession(
	ctx context.Context,
	tenantUUID uuid.UUID,
	partitionID int64,
	sessionID string,
) error {
	err := s.queries.DeleteFederatedSession(ctx, sqlcdb.DeleteFederatedSessionParams{
		PartitionID: partitionID,
		SessionID:   sessionID,
		TenantUuid:  toPGUUID(tenantUUID),
	})
	if err != nil {
		return fmt.Errorf("storage: failed to execute single logout row eviction: %w", err)
	}
	return nil
}

// PruneExpiredFederatedSessions sweeps old, obsolete upstream keys matching background cleaning intervals [6.3]
func (s *PostgresStorage) PruneExpiredFederatedSessions(ctx context.Context, now time.Time) (int64, error) {
	rowsAffected, err := s.queries.PruneExpiredFederatedSessions(ctx, toPGTimestamptz(now))
	if err != nil {
		return 0, fmt.Errorf("storage: clear task runtime failure on expired federated records: %w", err)
	}
	return rowsAffected, nil
}

func toDomainFederatedSession(row sqlcdb.FederatedSession, tenantUUID uuid.UUID) *model.FederatedSession {
	return &model.FederatedSession{
		ID:                   row.ID.Bytes, // Direct field unpacking safe for your compiled sqlc models
		TenantUUID:           tenantUUID,
		PartitionID:          row.PartitionID,
		SessionID:            row.SessionID,
		IdentityProviderID:   row.IdentityProviderID.Bytes,
		UpstreamSubject:      row.UpstreamSubject,
		UpstreamAccessToken:  valueOrEmpty(row.UpstreamAccessToken),
		UpstreamIDToken:      valueOrEmpty(row.UpstreamIDToken),
		UpstreamRefreshToken: valueOrEmpty(row.UpstreamRefreshToken),
		CreatedAt:            row.CreatedAt.Time,
		ExpiresAt:            row.ExpiresAt.Time,
	}
}

// SaveOutboundHandshake persists the outbound OIDC handshake state tracing metrics.
// It maps the URL-Safe Base64 state token string directly to the ID primary key.
func (s *PostgresStorage) SaveOutboundHandshake(ctx context.Context, handshake model.OutboundHandshakeSession) error {
	var targetURI *string
	if handshake.TargetURI != "" {
		targetURI = &handshake.TargetURI
	}

	var callbackURI *string
	if handshake.CallbackURI != "" {
		callbackURI = &handshake.CallbackURI
	}

	// Aligned to the comprehensive model containing PartitionID and CreatedAt
	err := s.queries.SaveOutboundHandshake(ctx, sqlcdb.SaveOutboundHandshakeParams{
		StateToken:         handshake.ID,                           // State token string acts as the primary key lookup slot
		TenantUuid:         toPGUUID(handshake.TenantID),           // CTE automatically resolves to internal int
		PartitionID:        handshake.PartitionID,                  // Enforces strict data isolation
		IdentityProviderID: toPGUUID(handshake.IdentityProviderID), // Links the active upstream configuration profile
		ClientID:           handshake.ClientID,                     // Tracks the consumer core client application
		CodeVerifier:       handshake.CodeVerifier,                 // High-entropy PKCE verifier secret string
		CreatedAt:          toPGTimestamptz(handshake.CreatedAt),   // Mandatory TTL clean up cron index anchor
		ExpiresAt:          toPGTimestamptz(handshake.ExpiresAt),   // 5-minute protocol window boundary ceiling
		TargetUri:          valueOrEmpty(targetURI),                // Remembers the intended landing zone target URL
		CallbackUri:        valueOrEmpty(callbackURI),              // Local verification return path parameter context
		SessionID:          toPGUUID(handshake.SessionID),          // The browser that started the flow
	})
	if err != nil {
		return fmt.Errorf("storage: failed to execute outbound handshake insert: %w", err)
	}
	return nil
}

// GetAndConsumeOutboundHandshake executes a single-trip atomic destructive read.
// This completely neutralizes Time-of-Check to Time-of-Use (TOCTOU) race condition vectors.
func (s *PostgresStorage) GetAndConsumeOutboundHandshake(ctx context.Context, tenantID uuid.UUID, stateToken string, sessionIDs []uuid.UUID) (*model.OutboundHandshakeSession, error) {
	pgSessionIDs := make([]pgtype.UUID, 0, len(sessionIDs))
	for _, id := range sessionIDs {
		pgSessionIDs = append(pgSessionIDs, toPGUUID(id))
	}

	// Relies on the atomic SQLC 'GetAndConsumeOutboundHandshake' (DELETE ... RETURNING) query structure.
	// This guarantees that a state-token string CAN ONLY BE READ ONCE across application nodes.
	row, err := s.queries.ConsumeOutboundHandshake(ctx, sqlcdb.ConsumeOutboundHandshakeParams{
		TenantUuid: toPGUUID(tenantID),
		StateToken: stateToken,
		SessionIds: pgSessionIDs,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("handshake state %s: %w", stateToken, port.ErrSessionNotFound)
		}
		return nil, fmt.Errorf("storage: atomic handshake consumption failure: %w", err)
	}

	providerUUID, err := pgUUIDToUUID(row.IdentityProviderID)
	if err != nil {
		return nil, fmt.Errorf("storage: corrupt handshake provider uuid data mapping: %w", err)
	}

	expiresAt, err := pgTimestamptzToTime(row.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("storage: corrupt handshake expires_at mapping: %w", err)
	}

	createdAt, err := pgTimestamptzToTime(row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("storage: corrupt handshake created_at mapping: %w", err)
	}

	return &model.OutboundHandshakeSession{
		ID:                 row.ID,
		TenantID:           tenantID,
		PartitionID:        row.PartitionID,
		IdentityProviderID: providerUUID,
		ClientID:           row.ClientID,
		CodeVerifier:       row.CodeVerifier,
		CreatedAt:          createdAt,
		ExpiresAt:          expiresAt,
		TargetURI:          valueOrEmpty(row.TargetUri),
		CallbackURI:        valueOrEmpty(row.CallbackUri),
		SessionID:          optionalUUID(row.SessionID),
	}, nil
}
