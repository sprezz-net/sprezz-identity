package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresStorage struct {
	pool    *pgxpool.Pool
	queries *sqlcdb.Queries
	appEnv  string
	tx      pgx.Tx // Optional: active transaction context for atomic operations
}

// Compile-time type assertions to guarantee strict structural compliance.
var (
	_ port.Storage          = (*PostgresStorage)(nil)
	_ port.ReadinessChecker = (*PostgresStorage)(nil)
)

var (
	_ port.CryptoStorage   = (*PostgresStorage)(nil)
	_ port.KeyRekeyStorage = (*PostgresStorage)(nil)
	_ port.AdminStorage    = (*PostgresStorage)(nil)
)

// TODO There's lots of storage functions using inline SQL queries. Assess which can be moved to query files.

// Ready reports whether the database answers. The pool is asked for a connection and pings it, so a database that is down,
// out of connections or too slow to answer in the time of the context is not ready.
func (s *PostgresStorage) Ready(ctx context.Context) error {
	if s.pool == nil {
		return errors.New("postgres: no connection pool")
	}
	return s.pool.Ping(ctx)
}

func NewPostgresStorage(pool *pgxpool.Pool, appEnv string) *PostgresStorage {
	return &PostgresStorage{
		pool:    pool,
		queries: sqlcdb.New(pool),
		appEnv:  appEnv,
	}
}

func toPGUUID(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}

func pgUUIDToUUID(pgUUID pgtype.UUID) (uuid.UUID, error) {
	if !pgUUID.Valid {
		return uuid.Nil, errors.New("invalid UUID value")
	}
	return uuid.UUID(pgUUID.Bytes), nil
}

func pgIntervalToDuration(interval pgtype.Interval) (time.Duration, error) {
	if !interval.Valid {
		return 0, errors.New("invalid interval value")
	}
	return time.Duration(interval.Microseconds) * time.Microsecond, nil
}

func toPGTimestamptz(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: true}
}

func pgTimestamptzToTime(pgTime pgtype.Timestamptz) (time.Time, error) {
	if !pgTime.Valid {
		return time.Time{}, errors.New("invalid timestamptz value")
	}
	return pgTime.Time, nil
}

func pgTimestamptzToTimeOrZero(pgTime pgtype.Timestamptz) time.Time {
	if !pgTime.Valid {
		return time.Time{}
	}
	return pgTime.Time
}

func toPGTimestamptzPtr(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{Valid: false}
	}
	return pgtype.Timestamptz{Time: *t, Valid: true}
}

func pgTimestamptzToTimePtr(pgTime pgtype.Timestamptz) *time.Time {
	if !pgTime.Valid {
		return nil
	}
	t := pgTime.Time
	return &t
}

func stringPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// timePtr is nil for a zero time, which the database stores as NULL.
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// optionalPGUUID maps uuid.Nil to NULL.
func optionalPGUUID(id uuid.UUID) pgtype.UUID {
	if id == uuid.Nil {
		return pgtype.UUID{}
	}
	return toPGUUID(id)
}

// optionalUUID maps NULL to uuid.Nil.
func optionalUUID(id pgtype.UUID) uuid.UUID {
	if !id.Valid {
		return uuid.Nil
	}
	return uuid.UUID(id.Bytes)
}

// nonNilAMR keeps the NOT NULL column from receiving NULL for a nil slice.
func nonNilAMR(amr []string) []string {
	if amr == nil {
		return []string{}
	}
	return amr
}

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

// db is what a plain statement runs on: the transaction the storage is part of, or the pool. A statement that goes to the
// pool from inside InTransaction runs on another connection: it cannot see what the transaction wrote, and what it writes
// stays when the transaction rolls back. The postgres package has no other use of the pool than this, Begin and Ping; a
// test keeps it so.
func (s *PostgresStorage) db() sqlcdb.DBTX {
	if s.tx != nil {
		return s.tx
	}
	return s.pool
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
