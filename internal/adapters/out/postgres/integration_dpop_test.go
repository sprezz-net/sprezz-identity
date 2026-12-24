package postgres

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIntegration_ADPoPProofIsRecordedOnce(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	until := time.Now().Add(time.Minute).UTC()

	first, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	second, err := s.ConsumeDPoPProof(ctx, "jti-1", until)
	require.NoError(t, err)
	other, err := s.ConsumeDPoPProof(ctx, "jti-2", until)
	require.NoError(t, err)

	assert.True(t, first)
	assert.False(t, second, "the same jti again is a replay")
	assert.True(t, other)
}

// A record whose window closed is taken over, whether or not the pruning has run: the answer cannot depend on it.
func TestIntegration_ADPoPProofWhoseWindowClosedCanBeRecordedAgain(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	_, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(-time.Minute).UTC())
	require.NoError(t, err)

	again, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(time.Minute).UTC())
	require.NoError(t, err)
	replay, err := s.ConsumeDPoPProof(ctx, "jti-old", time.Now().Add(time.Minute).UTC())
	require.NoError(t, err)

	assert.True(t, again)
	assert.False(t, replay, "and the new record guards as the first did")
}

// The database decides: of many requests with the same proof at the same moment, exactly one is the first.
func TestIntegration_OfManyRequestsWithOneDPoPProofExactlyOneWins(t *testing.T) {
	s := newIntegrationStorage(t)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeDPoPProof(context.Background(), "jti-race", time.Now().Add(time.Minute).UTC()); err == nil && ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), winners.Load())
}
