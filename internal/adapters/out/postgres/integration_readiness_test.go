package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What /readyz asks: the database answers.

func TestIntegration_ReadyWhenTheDatabaseAnswers(t *testing.T) {
	s := newIntegrationStorage(t)

	assert.NoError(t, s.Ready(context.Background()))
}

// A pool that has been closed cannot reach the database: that is what a database that went away looks like to the server,
// and the answer is an error, not a hang.
func TestIntegration_NotReadyWhenThePoolCanNoLongerReachTheDatabase(t *testing.T) {
	s := newIntegrationStorage(t)
	s.pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	assert.Error(t, s.Ready(ctx))
}

func TestIntegration_NotReadyWhenTheContextRunsOut(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.Error(t, s.Ready(ctx), "a probe whose time is up is not ready")
}

func TestReady_WithoutAPoolIsNotReady(t *testing.T) {
	require.Error(t, (&PostgresStorage{}).Ready(context.Background()))
}
