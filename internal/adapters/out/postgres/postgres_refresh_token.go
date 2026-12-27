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
	"github.com/jackc/pgx/v5/pgtype"
)

// SaveRefreshToken logs long-lived session chains while preserving multi-IdP validation track variables.
func (s *PostgresStorage) SaveRefreshToken(ctx context.Context, token model.RefreshToken) error {
	var parsedIDPUUID pgtype.UUID
	if token.IdentityProviderID != uuid.Nil {
		parsedIDPUUID = toPGUUID(token.IdentityProviderID)
	}

	err := s.queries.SaveRefreshToken(ctx, sqlcdb.SaveRefreshTokenParams{
		TokenID:               token.TokenID,
		ClientID:              token.ClientID,
		Subject:               token.Subject,
		Scopes:                token.Scopes,
		TokenFamilyID:         token.TokenFamilyID,
		IsUsed:                token.IsUsed,
		ExpiresAt:             toPGTimestamptz(token.ExpiresAt),
		IdentityProviderID:    parsedIDPUUID,
		IdentityProviderAlias: stringPtr(token.IdentityProviderAlias),
		SessionID:             stringPtr(token.SessionID),
		PartitionAlias:        token.PartitionAlias,
		Acr:                   token.ACR,
		Amr:                   nonNilAMR(token.AMR), // NOT NULL columns: a nil slice would be sent as NULL
		Audiences:             nonNilAMR(token.Audiences),
		ConfirmationJkt:       token.ConfirmationJKT,
		TenantUuid:            toPGUUID(token.TenantID),
	})
	if err != nil {
		return fmt.Errorf("save refresh token: %w", err)
	}
	return nil
}

// GetRefreshToken loads an active or replayed refresh token lineage row.
func (s *PostgresStorage) GetRefreshToken(ctx context.Context, tokenID string) (*model.RefreshToken, error) {
	row, err := s.queries.GetRefreshToken(ctx, tokenID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("refresh token %s: %w", tokenID, port.ErrSessionNotFound)
		}
		return nil, fmt.Errorf("get refresh token: %w", err)
	}

	tenantUUID, err := pgUUIDToUUID(row.TenantUuid)
	if err != nil {
		return nil, fmt.Errorf("get refresh token: parse tenant UUID: %w", err)
	}

	expiresAt, err := pgTimestamptzToTime(row.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("get refresh token: parse expires_at: %w", err)
	}

	createdAt, err := pgTimestamptzToTime(row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("get refresh token: parse created_at: %w", err)
	}

	var localIDPUUID uuid.UUID
	if row.IdentityProviderID.Valid {
		localIDPUUID, _ = pgUUIDToUUID(row.IdentityProviderID)
	}

	return &model.RefreshToken{
		TokenID:               row.TokenID,
		TenantID:              tenantUUID,
		ClientID:              row.ClientID,
		Subject:               row.Subject,
		Scopes:                row.Scopes,
		TokenFamilyID:         row.TokenFamilyID,
		IsUsed:                row.IsUsed,
		ExpiresAt:             expiresAt,
		CreatedAt:             createdAt,
		IdentityProviderID:    localIDPUUID,
		IdentityProviderAlias: valueOrEmpty(row.IdentityProviderAlias),
		SessionID:             valueOrEmpty(row.SessionID),
		PartitionAlias:        row.PartitionAlias,
		ACR:                   row.Acr,
		AMR:                   row.Amr,
		Audiences:             row.Audiences,
		ConfirmationJKT:       row.ConfirmationJkt,
	}, nil
}

// MarkRefreshTokenUsed marks the token used, once: the update only matches a token that is not used yet, so of two requests
// that present it at the same moment one changes the row and gets true, and the other gets false.
func (s *PostgresStorage) MarkRefreshTokenUsed(ctx context.Context, tokenID string) (bool, error) {
	rows, err := s.queries.MarkRefreshTokenUsed(ctx, tokenID)
	if err != nil {
		return false, fmt.Errorf("mark refresh token used: %w", err)
	}
	return rows == 1, nil
}

func (s *PostgresStorage) RevokeRefreshTokenFamily(ctx context.Context, tokenFamilyID string) error {
	err := s.queries.RevokeRefreshTokenFamily(ctx, tokenFamilyID)
	if err != nil {
		return fmt.Errorf("revoke refresh token family: %w", err)
	}
	return nil
}
