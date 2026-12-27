package postgres

import (
	"context"
	"errors"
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
