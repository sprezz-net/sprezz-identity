package audit

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/port/portmock"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestThrottle_TheMemoryIsBoundedAndAnEventThatDoesNotFitIsReported(t *testing.T) {
	th, sink, _ := newThrottle(3)

	for i := 0; i < 10; i++ {
		require.NoError(t, th.Publish(context.Background(), refused(fmt.Sprintf("203.0.113.%d", i), "c", "r")))
	}

	assert.Equal(t, 10, sink.count(), "an event with no slot to be tracked in is let through, not hidden")
	assert.Equal(t, uint64(7), th.Untracked())
	assert.LessOrEqual(t, len(th.seen), 3)
}

func TestThrottle_KeysWhoseWindowIsOverAreForgotten(t *testing.T) {
	th, _, clock := newThrottle(100)
	for i := 0; i < 20; i++ {
		require.NoError(t, th.Publish(context.Background(), refused(fmt.Sprintf("198.51.100.%d", i), "c", "r")))
	}
	require.Len(t, th.seen, 20)

	clock.Advance(3 * time.Minute)
	require.NoError(t, th.Publish(context.Background(), refused("203.0.113.1", "c", "r")))

	assert.Len(t, th.seen, 1, "the twenty that were not heard from again are gone")
}

// What is held back and never followed by another event is owed to the trail: it stays known, and is not swept away.
func TestThrottle_AKeyWithAnUnreportedCountIsNotSwept(t *testing.T) {
	th, sink, clock := newThrottle(100)
	for i := 0; i < 4; i++ {
		require.NoError(t, th.Publish(context.Background(), refused("203.0.113.7", "c", "r")))
	}
	clock.Advance(3 * time.Minute)
	require.NoError(t, th.Publish(context.Background(), refused("203.0.113.9", "c", "r")))

	assert.Equal(t, uint64(3), th.Suppressed(), "still counted")
	require.NoError(t, th.Publish(context.Background(), refused("203.0.113.7", "c", "r")))
	assert.Equal(t, "3", sink.events[len(sink.events)-1].Details["suppressed"])
}

func TestThrottle_IsSafeForConcurrentUse(t *testing.T) {
	th, sink, _ := newThrottle(100)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = th.Publish(context.Background(), refused("203.0.113.7", "c", "r"))
		}()
	}
	wg.Wait()

	assert.Equal(t, 1, sink.count())
	assert.Equal(t, uint64(49), th.Suppressed())
}

func TestThrottle_TheDefaultsApplyToNonPositiveSettings(t *testing.T) {
	th := NewThrottle(&collected{}, portmock.NewMockClock(time.Now()), 0, 0)

	assert.Equal(t, DefaultThrottleWindow, th.window)
	assert.Equal(t, DefaultThrottleKeys, th.maxKeys)
}
