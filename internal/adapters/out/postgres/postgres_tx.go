package postgres

import (
	"context"
	"fmt"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/port"
)

func (s *PostgresStorage) InTransaction(ctx context.Context, fn func(txRepo port.Storage) error) error {
	// 1. Check if this repository instance is already operating inside an active parent transaction
	if s.tx != nil {
		return fn(s) // Re-use the existing transaction context cleanly to prevent deadlocks
	}

	// 2. Open a fresh top-level transaction boundary over the high-performance pool
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to begin transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx) // Safe fallback: triggers an automatic rollback on failures or panics
	}()

	// 3. Build a dedicated repository copy, wrapping the live pgx.Tx handle cleanly
	txStorage := &PostgresStorage{
		pool:    s.pool,
		queries: s.queries.WithTx(tx), // Dynamic sqlc interceptor re-routing injection wrapper
		appEnv:  s.appEnv,
		tx:      tx, // Safely locks down the active pipeline handle
	}

	// 4. Fire the callback containing the business use case and live network sockets
	if err := fn(txStorage); err != nil {
		return err // Errors caught here force an automatic transaction rollback across the defer hook
	}

	// 5. Handshake confirmed by the HTTP delivery layer: commit modifications down to disk atomically
	return tx.Commit(ctx)
}

// joinTx runs fn with the queries of the transaction the storage is part of, and commits only when it began that
// transaction itself. Inside InTransaction the caller decides: fn's writes stay pending until the outer transaction
// commits, and are undone when it fails. Outside one, fn runs in a transaction of its own.
//
// A method that writes several rows uses it instead of s.pool.Begin, which would commit on its own connection and
// leave those rows behind when the surrounding transaction rolls back.
func (s *PostgresStorage) joinTx(ctx context.Context, what string, fn func(q *sqlcdb.Queries) error) error {
	if s.tx != nil {
		return fn(s.queries)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: failed to begin the %s transaction: %w", what, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := fn(s.queries.WithTx(tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: failed to commit the %s transaction: %w", what, err)
	}
	return nil
}
