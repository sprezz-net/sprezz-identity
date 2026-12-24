package memory

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemory_ADPoPProofIsRecordedOnce(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	until := time.Now().Add(time.Minute)

	first, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	second, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	other, err := s.ConsumeDPoPProof(ctx, "jti-2", until)
	require.NoError(t, err)

	assert.True(t, first)
	assert.False(t, second, "the same jti again is a replay")
	assert.True(t, other, "another jti is not")
}

// Once the window of a proof has closed its jti may be recorded again; the record does not outlive its use.
func TestMemory_ADPoPProofWhoseWindowClosedCanBeRecordedAgain(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	_, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(-time.Second))
	require.NoError(t, err)

	again, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(time.Minute))

	require.NoError(t, err)
	assert.True(t, again)
}

func TestMemory_OfManyRequestsWithOneDPoPProofExactlyOneWins(t *testing.T) {
	s := NewStorage("production")
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeDPoPProof(context.Background(), "jti-race", time.Now().Add(time.Minute)); err == nil && ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), winners.Load())
}
