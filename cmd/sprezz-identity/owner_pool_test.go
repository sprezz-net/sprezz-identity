package main

import (
	"context"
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
	cfg := &config.Config{Database: config.DatabaseConfig{URL: base, OwnerURL: base + "&statement_timeout=5000"}}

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
