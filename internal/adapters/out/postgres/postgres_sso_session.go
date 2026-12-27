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
)

func (s *PostgresStorage) SaveSSOSession(ctx context.Context, session model.SSOSession, tokenHash []byte) error {
	err := s.queries.SaveSSOSession(ctx, sqlcdb.SaveSSOSessionParams{
		TokenHash:          tokenHash,
		ID:                 toPGUUID(session.ID),
		TenantUuid:         toPGUUID(session.TenantID),
		PartitionID:        session.PartitionID,
		UserProfileID:      optionalPGUUID(session.UserProfileID),
		State:              sqlcdb.SsoSessionState(session.State),
		IdentityProviderID: optionalPGUUID(session.IdentityProviderID),
		Acr:                session.ACR,
		Amr:                nonNilAMR(session.AMR),
		AuthTime:           toPGTimestamptz(session.AuthTime),
		CreatedAt:          toPGTimestamptz(session.CreatedAt),
		LastSeenAt:         toPGTimestamptz(session.LastSeenAt),
		ExpiresAt:          toPGTimestamptz(session.ExpiresAt),
		IdleExpiresAt:      toPGTimestamptz(session.IdleExpiresAt),
	})
	if err != nil {
		return fmt.Errorf("save sso session: %w", err)
	}
	return nil
}

// GetLiveSSOSession reads one pending or active session by the hash of its cookie secret in a single primary-key
// lookup.
func (s *PostgresStorage) GetLiveSSOSession(ctx context.Context, tenantID uuid.UUID, tokenHash []byte, now time.Time) (*model.SSOSession, error) {
	row, err := s.queries.GetLiveSSOSession(ctx, sqlcdb.GetLiveSSOSessionParams{
		TokenHash:  tokenHash,
		TenantUuid: toPGUUID(tenantID),
		Now:        toPGTimestamptz(now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, port.ErrSessionNotFound
		}
		return nil, fmt.Errorf("get sso session: %w", err)
	}

	id, err := pgUUIDToUUID(row.ID)
	if err != nil {
		return nil, fmt.Errorf("parse sso session id: %w", err)
	}

	return &model.SSOSession{
		ID:                 id,
		TenantID:           tenantID,
		PartitionID:        row.PartitionID,
		State:              model.SSOSessionState(row.State),
		UserProfileID:      optionalUUID(row.UserProfileID),
		IdentityProviderID: optionalUUID(row.IdentityProviderID),
		ACR:                row.Acr,
		AMR:                row.Amr,
		AuthTime:           pgTimestamptzToTimeOrZero(row.AuthTime),
		CreatedAt:          pgTimestamptzToTimeOrZero(row.CreatedAt),
		LastSeenAt:         pgTimestamptzToTimeOrZero(row.LastSeenAt),
		ExpiresAt:          pgTimestamptzToTimeOrZero(row.ExpiresAt),
		IdleExpiresAt:      pgTimestamptzToTimeOrZero(row.IdleExpiresAt),
	}, nil
}

// PromoteSSOSession makes a pending session active under a new token hash. The update only matches a pending,
// unexpired session of the partition, so of two concurrent promotions exactly one succeeds.
func (s *PostgresStorage) PromoteSSOSession(ctx context.Context, session model.SSOSession, newTokenHash []byte, now time.Time) error {
	rows, err := s.queries.PromoteSSOSession(ctx, sqlcdb.PromoteSSOSessionParams{
		NewTokenHash:       newTokenHash,
		UserProfileID:      toPGUUID(session.UserProfileID),
		IdentityProviderID: optionalPGUUID(session.IdentityProviderID),
		Acr:                session.ACR,
		Amr:                nonNilAMR(session.AMR),
		AuthTime:           toPGTimestamptz(session.AuthTime),
		LastSeenAt:         toPGTimestamptz(session.LastSeenAt),
		ExpiresAt:          toPGTimestamptz(session.ExpiresAt),
		IdleExpiresAt:      toPGTimestamptz(session.IdleExpiresAt),
		ID:                 toPGUUID(session.ID),
		PartitionID:        session.PartitionID,
		Now:                toPGTimestamptz(now),
		TenantUuid:         toPGUUID(session.TenantID),
	})
	if err != nil {
		return fmt.Errorf("promote sso session: %w", err)
	}
	if rows == 0 {
		return port.ErrSessionNotFound
	}
	return nil
}

// TouchSSOSession moves the idle deadline of a session forward.
func (s *PostgresStorage) TouchSSOSession(ctx context.Context, tenantID uuid.UUID, tokenHash []byte, lastSeenAt time.Time, idleExpiresAt time.Time) error {
	if err := s.queries.TouchSSOSession(ctx, sqlcdb.TouchSSOSessionParams{
		TokenHash:     tokenHash,
		TenantUuid:    toPGUUID(tenantID),
		LastSeenAt:    toPGTimestamptz(lastSeenAt),
		IdleExpiresAt: toPGTimestamptz(idleExpiresAt),
	}); err != nil {
		return fmt.Errorf("touch sso session: %w", err)
	}
	return nil
}

// DeleteSSOSession removes one session by its public ID. Deleting an unknown session is not an error.
func (s *PostgresStorage) DeleteSSOSession(ctx context.Context, tenantID uuid.UUID, sessionID uuid.UUID) error {
	if err := s.queries.DeleteSSOSessionByID(ctx, sqlcdb.DeleteSSOSessionByIDParams{
		ID:         toPGUUID(sessionID),
		TenantUuid: toPGUUID(tenantID),
	}); err != nil {
		return fmt.Errorf("delete sso session: %w", err)
	}
	return nil
}

// DeleteSSOSessionsByUser removes every session of a user.
func (s *PostgresStorage) DeleteSSOSessionsByUser(ctx context.Context, tenantID uuid.UUID, userProfileID uuid.UUID) error {
	if err := s.queries.DeleteSSOSessionsByUser(ctx, sqlcdb.DeleteSSOSessionsByUserParams{
		UserProfileID: toPGUUID(userProfileID),
		TenantUuid:    toPGUUID(tenantID),
	}); err != nil {
		return fmt.Errorf("delete sso sessions by user: %w", err)
	}
	return nil
}
