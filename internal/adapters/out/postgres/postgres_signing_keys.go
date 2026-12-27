package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// GetTenantDEK extracts the envelope encryption metadata directly from the tenants row.
func (s *PostgresStorage) GetTenantDEK(ctx context.Context, tenantUUID uuid.UUID) ([]byte, []byte, error) {
	row, err := s.queries.ResolveTenantByUUID(ctx, toPGUUID(tenantUUID)) // Wrapped with toPGUUID
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, fmt.Errorf("tenant metadata not found: %w", err)
		}
		return nil, nil, err
	}
	return row.EncryptedDek, row.DekNonce, nil
}

// InsertTenantDEK provisions the 32-byte key wrapper of a tenant, only while it has none: the signing keys in storage
// are encrypted with the first one stored, so a second node that generated its own must not replace it.
func (s *PostgresStorage) InsertTenantDEK(ctx context.Context, tenantUUID uuid.UUID, encryptedDEK, nonce []byte) error {
	rows, err := s.queries.SetTenantDEKIfUnset(ctx, sqlcdb.SetTenantDEKIfUnsetParams{
		TenantUuid:   toPGUUID(tenantUUID),
		EncryptedDek: encryptedDEK,
		DekNonce:     nonce,
	})
	if err != nil {
		return fmt.Errorf("storage: failed to store the tenant data encryption key: %w", err)
	}
	if rows == 0 {
		return port.ErrTenantDEKExists
	}
	return nil
}

// GetActiveSigningKeys loads all private keys currently required to sign tokens.
func (s *PostgresStorage) GetActiveSigningKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	// 1. Query for the active signing keys for the tenant, returning a slice of sqlc-generated row structs
	rows, err := s.queries.GetActiveSigningKeys(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return nil, fmt.Errorf("storage: failed loading active signing keys: %w", err)
	}

	// 2. Hydrate the driver row payloads back into standard, un-annotated pure domain model entity objects
	keys := make([]model.SigningKey, 0, len(rows))
	for _, row := range rows {
		var jwk map[string]any
		if len(row.PublicJwkJson) > 0 {
			if err := json.Unmarshal([]byte(row.PublicJwkJson), &jwk); err != nil {
				return nil, fmt.Errorf("storage: failed to parse stored public jwk: %w", err)
			}
		}

		keys = append(keys, model.SigningKey{
			Kid:                    row.Kid,
			Algorithm:              row.Algorithm,
			IsActiveSigning:        true,
			CreatedAt:              pgTimestamptzToTimeOrZero(row.CreatedAt),
			PublicJWK:              jwk,
			RawEncryptedPrivateKey: row.EncryptedPrivateKey,
			CryptoNonce:            row.Nonce,
		})
	}

	return keys, nil
}

// GetActiveVerificationKeys streams all valid verification public targets without decrypting anything.
func (s *PostgresStorage) GetActiveVerificationKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	rows, err := s.queries.GetActiveVerificationKeys(ctx, toPGUUID(tenantUUID)) // Wrapped with toPGUUID
	if err != nil {
		return nil, err
	}

	var keys []model.SigningKey
	for _, row := range rows {
		var jwk map[string]any
		if err := json.Unmarshal([]byte(row.PublicJwkJson), &jwk); err != nil {
			return nil, fmt.Errorf("malformed public key array: %w", err)
		}

		keys = append(keys, model.SigningKey{
			Kid:             row.Kid,
			Algorithm:       row.Algorithm,
			PublicJWK:       jwk,
			IsActiveSigning: row.IsActiveSigning,
			CreatedAt:       pgTimestamptzToTimeOrZero(row.CreatedAt),
			ActivatesAt:     pgTimestamptzToTimeOrZero(row.ActivatesAt),
			DemotedAt:       pgTimestamptzToTimeOrZero(row.DemotedAt),
		})
	}
	return keys, nil
}

// InsertSigningKeys stores keys as the active signing and verification keys of a tenant, all or none. A tenant that
// already has an active signing key of one of the algorithms is refused with ErrSigningKeyConflict.
func (s *PostgresStorage) InsertSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to begin the signing key transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := insertSigningKeys(ctx, s.queries.WithTx(tx), tenantUUID, keys); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return mapSigningKeyConflict(err)
	}
	return nil
}

// StageSigningKeys stores keys as the next keys of a tenant, published and verifying but not signing until their
// ActivatesAt, all or none. A tenant that has staged keys already is refused with ErrSigningKeyConflict: the first node
// to stage wins, and the others find its keys.
func (s *PostgresStorage) StageSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to begin the key staging transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := insertSigningKeysAs(ctx, s.queries.WithTx(tx), tenantUUID, keys, false); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return mapSigningKeyConflict(err)
	}
	return nil
}

// ActivateSigningKeys makes the staged keys whose time has come sign, and demotes the keys that signed until now, in one
// transaction. The unique index on active keys makes two nodes that do it at once safe: the second finds nothing left
// to promote, or is refused and finds the work done.
func (s *PostgresStorage) ActivateSigningKeys(ctx context.Context, now time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("storage: failed to begin the key activation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	txQueries := s.queries.WithTx(tx)
	if err := txQueries.DemoteSigningKeysWithDueSuccessor(ctx, toPGTimestamptz(now)); err != nil {
		return 0, fmt.Errorf("storage: failed to demote the signing keys that are replaced: %w", err)
	}
	promoted, err := txQueries.PromoteDueSigningKeys(ctx, toPGTimestamptz(now))
	if err != nil {
		return 0, mapSigningKeyConflict(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, mapSigningKeyConflict(err)
	}
	return promoted, nil
}

// TenantsDueForNextKeys lists the tenants whose keys that sign were created at or before activeBefore and that have no
// staged keys.
func (s *PostgresStorage) TenantsDueForNextKeys(ctx context.Context, activeBefore time.Time, batch int) ([]uuid.UUID, error) {
	rows, err := s.queries.GetTenantsDueForNextKeys(ctx, sqlcdb.GetTenantsDueForNextKeysParams{
		ActiveBefore: toPGTimestamptz(activeBefore), Batch: int32(batch),
	})
	if err != nil {
		return nil, fmt.Errorf("storage: failed to list the tenants due for new signing keys: %w", err)
	}
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		id, err := pgUUIDToUUID(row)
		if err != nil {
			return nil, fmt.Errorf("storage: decode a tenant id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// RetireSigningKeys stops the keys demoted at or before demotedBefore from verifying, for every tenant.
func (s *PostgresStorage) RetireSigningKeys(ctx context.Context, demotedBefore time.Time) (int64, error) {
	retired, err := s.queries.RetireSigningKeys(ctx, toPGTimestamptz(demotedBefore))
	if err != nil {
		return 0, fmt.Errorf("storage: failed to retire the old signing keys: %w", err)
	}
	return retired, nil
}

// insertSigningKeys writes keys that sign from the start, through the given (transactional) queries.
func insertSigningKeys(ctx context.Context, q *sqlcdb.Queries, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	return insertSigningKeysAs(ctx, q, tenantUUID, keys, true)
}

// insertSigningKeysAs writes every key, as signing keys or as staged ones, through the given (transactional) queries.
func insertSigningKeysAs(ctx context.Context, q *sqlcdb.Queries, tenantUUID uuid.UUID, keys []model.SigningKey, signing bool) error {
	if err := requireSealedUnderCurrent(ctx, q, tenantUUID, keys); err != nil {
		return err
	}
	for _, key := range keys {
		jwk, err := json.Marshal(key.PublicJWK)
		if err != nil {
			return fmt.Errorf("storage: failed to encode the public key %s: %w", key.Kid, err)
		}
		// Postgres 18 computes the UUIDv7 primary key.
		if _, err := q.InsertSigningKey(ctx, sqlcdb.InsertSigningKeyParams{
			TenantUuid:           toPGUUID(tenantUUID),
			Kid:                  key.Kid,
			Algorithm:            key.Algorithm,
			EncryptedPrivateKey:  key.RawEncryptedPrivateKey,
			PublicJwkJson:        string(jwk),
			Nonce:                key.CryptoNonce,
			IsActiveSigning:      signing,
			IsActiveVerification: true,
			CreatedAt:            toPGTimestamptzPtr(timePtr(key.CreatedAt)),
			ActivatesAt:          toPGTimestamptzPtr(timePtr(key.ActivatesAt)),
		}); err != nil {
			return mapSigningKeyConflict(err)
		}
	}
	return nil
}

// requireSealedUnderCurrent refuses keys that were sealed with a data encryption key that is not the tenant's anymore
// (port.ErrDEKChanged). It takes a shared lock on the tenant row, which lasts until the transaction ends: a replacement of
// the DEK has to wait for these keys to be stored, and then finds them among the keys it encrypts again. A key that names
// no DEK is not checked.
func requireSealedUnderCurrent(ctx context.Context, q *sqlcdb.Queries, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	if !slices.ContainsFunc(keys, func(k model.SigningKey) bool { return len(k.SealedUnder) > 0 }) {
		return nil
	}
	current, err := q.LockTenantDEKNonceForShare(ctx, toPGUUID(tenantUUID))
	if err != nil {
		return fmt.Errorf("storage: failed to read the data encryption key of the tenant: %w", err)
	}
	for _, k := range keys {
		if len(k.SealedUnder) > 0 && !bytes.Equal(k.SealedUnder, current) {
			return port.ErrDEKChanged
		}
	}
	return nil
}

// mapSigningKeyConflict turns a violation of the one-active-key or one-staged-key per algorithm index into
// ErrSigningKeyConflict.
func mapSigningKeyConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && (pgErr.ConstraintName == "uq_signing_keys_active_per_algorithm" || pgErr.ConstraintName == "uq_signing_keys_staged_per_algorithm") {
		return fmt.Errorf("storage: %w", port.ErrSigningKeyConflict)
	}
	return fmt.Errorf("storage: failed to store the signing keys: %w", err)
}
