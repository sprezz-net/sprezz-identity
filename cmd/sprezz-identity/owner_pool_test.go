package main

import (
	"context"
	"net/url"
	"os"
	"testing"

	"sprezz-identity/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The local profile has no owner: the one connection of the server does everything, and there is no pool to open.
func TestOpenOwnerPool_WithoutAnOwnerThereIsNoPool(t *testing.T) {
	cfg := &config.Config{Database: config.DatabaseConfig{URL: "postgres://m:p@localhost:1/d"}}

	pool, err := openOwnerPool(context.Background(), cfg)

	require.NoError(t, err)
	assert.Nil(t, pool)
}

// A connection string that does not parse is refused without saying what was in it: it may hold the password.
func TestOpenOwnerPool_ABadOwnerURLIsRefusedWithoutEchoingIt(t *testing.T) {
	cfg := &config.Config{Database: config.DatabaseConfig{OwnerURL: "postgres://owner:hunter2secret@localhost:notaport/d"}}

	pool, err := openOwnerPool(context.Background(), cfg)

	require.Error(t, err)
	assert.Nil(t, pool)
	assert.NotContains(t, err.Error(), "hunter2secret")
	assert.NotContains(t, err.Error(), "notaport")
}

// The owner pool is small, and a statement timeout in its URL does not apply to it: partitions are made and dropped on it, and
// that can take longer than the timeout of the server.
func TestOpenOwnerPool_IsSmallAndTakesNoStatementTimeout(t *testing.T) {
	base := os.Getenv("SPREZZ_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("SPREZZ_TEST_DATABASE_URL is not set")
	}
	cfg := &config.Config{Database: config.DatabaseConfig{URL: base, OwnerURL: withQueryParam(t, base, "statement_timeout", "5000")}}

	pool, err := openOwnerPool(context.Background(), cfg)

	require.NoError(t, err)
	t.Cleanup(pool.Close)
	assert.Equal(t, int32(2), pool.Config().MaxConns)
	assert.NotContains(t, pool.Config().ConnConfig.RuntimeParams, "statement_timeout")

	// and the connection really has none
	var timeout string
	require.NoError(t, pool.QueryRow(context.Background(), `SHOW statement_timeout`).Scan(&timeout))
	assert.Equal(t, "0", timeout)
}

// withQueryParam sets a parameter in the query of a connection URL, whether or not the URL has a query already. The URL of
// SPREZZ_TEST_DATABASE_URL is whatever the person running the tests wrote (with or without ?sslmode=disable), so it is taken
// apart and put together again and never appended to: appending "&x=y" to a URL without a query made "x=y" part of the name
// of the database.
func withQueryParam(t *testing.T, raw, name, value string) string {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// The helper keeps what the URL has and adds what it lacks, so the test above works for a URL with a query and for one without.
func TestWithQueryParam_WorksForAURLWithAndWithoutAQuery(t *testing.T) {
	assert.Equal(t, "postgres://it:it@localhost:55432/it?statement_timeout=5000",
		withQueryParam(t, "postgres://it:it@localhost:55432/it", "statement_timeout", "5000"))
	assert.Equal(t, "postgres://it:it@localhost:5432/it?sslmode=disable&statement_timeout=5000",
		withQueryParam(t, "postgres://it:it@localhost:5432/it?sslmode=disable", "statement_timeout", "5000"))
	assert.Equal(t, "postgres://it:it@localhost:5432/it?statement_timeout=9",
		withQueryParam(t, "postgres://it:it@localhost:5432/it?statement_timeout=1", "statement_timeout", "9"), "an existing value is replaced, not doubled")
}
