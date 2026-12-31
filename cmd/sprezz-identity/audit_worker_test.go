package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingRunner struct {
	runs   atomic.Int32
	result port.AuditMaintenanceResult
	err    error
}

func (c *countingRunner) Maintain(context.Context) (port.AuditMaintenanceResult, error) {
	c.runs.Add(1)
	return c.result, c.err
}

// The partitions have to exist before the first event: the first run is made before the function returns.
func TestRunAuditMaintenance_RunsOnceAtStartAndThenOnEveryTick(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := &countingRunner{}

	runAuditMaintenance(ctx, runner, 10*time.Millisecond)

	require.Equal(t, int32(1), runner.runs.Load(), "the start does not wait for a tick")
	require.Eventually(t, func() bool { return runner.runs.Load() >= 3 }, 2*time.Second, 5*time.Millisecond)
}

func TestRunAuditMaintenance_StopsWhenTheContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	runner := &countingRunner{}
	runAuditMaintenance(ctx, runner, 10*time.Millisecond)

	cancel()
	time.Sleep(50 * time.Millisecond) // lets a run that was already due finish
	settled := runner.runs.Load()
	time.Sleep(80 * time.Millisecond)

	assert.Equal(t, settled, runner.runs.Load(), "no run after the worker stopped")
}

func TestRunAuditMaintenance_AFailedRunIsLoggedAndTriedAgain(t *testing.T) {
	logs := captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := &countingRunner{err: errors.New("db down")}

	runAuditMaintenance(ctx, runner, 10*time.Millisecond)

	require.Eventually(t, func() bool { return runner.runs.Load() >= 2 }, 2*time.Second, 5*time.Millisecond)
	assert.Contains(t, logs.String(), "db down")
}

func TestRunAuditMaintenance_ADroppedPartitionIsLogged(t *testing.T) {
	logs := captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runAuditMaintenance(ctx, &countingRunner{result: port.AuditMaintenanceResult{PartitionsDropped: 2}}, time.Hour)

	assert.Contains(t, logs.String(), "dropped 2 expired partition")
}

func TestRunAuditMaintenance_ANonPositiveIntervalDoesNotPanic(t *testing.T) {
	assert.NotPanics(t, func() { runAuditMaintenance(context.Background(), &countingRunner{}, 0) })
}
