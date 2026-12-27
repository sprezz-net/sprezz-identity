package postgres

import (
	"context"
	"fmt"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// GetSigningKeysForRekey returns every key row of the tenant with its encrypted private key.
func (s *PostgresStorage) GetSigningKeysForRekey(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	rows, err := s.queries.ListSigningKeysForRekey(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return nil, fmt.Errorf("storage: failed to list the signing keys of the tenant: %w", err)
	}
	keys := make([]model.SigningKey, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, model.SigningKey{
			Kid: row.Kid, Algorithm: row.Algorithm, RawEncryptedPrivateKey: row.EncryptedPrivateKey, CryptoNonce: row.Nonce,
		})
	}
	return keys, nil
}

// RewrapTenantDEK stores a DEK wrapped with another master key, while the stored one is still the one wrapped with
// expectedNonce. The DEK is the same, so no signing key is touched.
func (s *PostgresStorage) RewrapTenantDEK(ctx context.Context, tenantUUID uuid.UUID, expectedNonce, encryptedDEK, nonce []byte) error {
	rows, err := s.queries.ReplaceTenantDEK(ctx, sqlcdb.ReplaceTenantDEKParams{
		TenantUuid: toPGUUID(tenantUUID), ExpectedNonce: expectedNonce, EncryptedDek: encryptedDEK, DekNonce: nonce,
	})
	if err != nil {
		return fmt.Errorf("storage: failed to store the wrapped data encryption key: %w", err)
	}
	if rows == 0 {
		return port.ErrDEKChanged
	}
	return nil
}

// ReplaceTenantDEK stores a new wrapped DEK and every signing key of the tenant encrypted with it, in one transaction.
// The update of the tenant row comes first and holds the row, so a node that stores keys at the same time either did so
// before (its keys are among the ones read below, and the call is refused because they are not among the resealed ones)
// or finds the DEK replaced and is refused itself.
func (s *PostgresStorage) ReplaceTenantDEK(ctx context.Context, tenantUUID uuid.UUID, expectedNonce, encryptedDEK, nonce []byte, resealed []model.SigningKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to begin the data encryption key transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.queries.WithTx(tx)

	rows, err := q.ReplaceTenantDEK(ctx, sqlcdb.ReplaceTenantDEKParams{
		TenantUuid: toPGUUID(tenantUUID), ExpectedNonce: expectedNonce, EncryptedDek: encryptedDEK, DekNonce: nonce,
	})
	if err != nil {
		return fmt.Errorf("storage: failed to store the wrapped data encryption key: %w", err)
	}
	if rows == 0 {
		return port.ErrDEKChanged
	}
	if err := resealSigningKeys(ctx, q, tenantUUID, resealed); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: failed to commit the data encryption key replacement: %w", err)
	}
	return nil
}

// resealSigningKeys stores the encrypted private keys of resealed, which must be exactly the keys the tenant has.
func resealSigningKeys(ctx context.Context, q *sqlcdb.Queries, tenantUUID uuid.UUID, resealed []model.SigningKey) error {
	stored, err := q.ListSigningKeysForRekey(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return fmt.Errorf("storage: failed to list the signing keys of the tenant: %w", err)
	}
	if len(stored) != len(resealed) {
		return port.ErrDEKChanged
	}
	inStorage := make(map[string]struct{}, len(stored))
	for _, row := range stored {
		inStorage[row.Kid] = struct{}{}
	}
	for _, key := range resealed {
		if _, ok := inStorage[key.Kid]; !ok {
			return port.ErrDEKChanged
		}
		updated, err := q.ResealSigningKey(ctx, sqlcdb.ResealSigningKeyParams{
			TenantUuid: toPGUUID(tenantUUID), Kid: key.Kid, EncryptedPrivateKey: key.RawEncryptedPrivateKey, Nonce: key.CryptoNonce,
		})
		if err != nil {
			return fmt.Errorf("storage: failed to store the signing key %s: %w", key.Kid, err)
		}
		if updated != 1 {
			return port.ErrDEKChanged
		}
	}
	return nil
}

// ReplaceStagedSigningKeys discards the staged keys of the tenant and stages keys in their place, all or none.
func (s *PostgresStorage) ReplaceStagedSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to begin the key staging transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.queries.WithTx(tx)

	if _, err := q.DeleteStagedSigningKeys(ctx, toPGUUID(tenantUUID)); err != nil {
		return fmt.Errorf("storage: failed to discard the staged signing keys: %w", err)
	}
	if err := insertSigningKeysAs(ctx, q, tenantUUID, keys, false); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return mapSigningKeyConflict(err)
	}
	return nil
}

// RetireDemotedSigningKeys stops every demoted key of the tenant from verifying.
func (s *PostgresStorage) RetireDemotedSigningKeys(ctx context.Context, tenantUUID uuid.UUID) (int64, error) {
	retired, err := s.queries.RetireDemotedSigningKeysOfTenant(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return 0, fmt.Errorf("storage: failed to retire the demoted signing keys: %w", err)
	}
	return retired, nil
}
