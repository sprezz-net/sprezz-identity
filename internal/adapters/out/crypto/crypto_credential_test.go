package crypto

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The dummy hash is a real Argon2id hash with the parameters of HashCredential, so comparing against it is as much
// work as comparing against a stored credential. A hash that did not parse would return at once and defeat the point.
func TestJWTSigner_CompareAgainstDummyCostsAsMuchAsARealComparison(t *testing.T) {
	signer := newTestSigner(t)
	real, err := signer.HashCredential("a-real-password")
	require.NoError(t, err)

	timeOf := func(f func()) time.Duration {
		f() // warm up: the first run allocates the memory block
		start := time.Now()
		for range 3 {
			f()
		}
		return time.Since(start) / 3
	}
	dummy := timeOf(func() { signer.CompareAgainstDummy("guess") })
	stored := timeOf(func() { _, _ = signer.CompareCredential(real, "guess") })

	// Argon2id at 64 MiB takes tens of milliseconds. An invalid hash would take microseconds, so a generous band
	// separates the two without making the test depend on the speed of the machine.
	assert.Greater(t, dummy, stored/3, "the dummy comparison does the work of a real one (dummy %s, real %s)", dummy, stored)
	assert.Less(t, dummy, stored*3, "and no more (dummy %s, real %s)", dummy, stored)
}

func TestJWTSigner_TheDummyHashIsMadeOnceAndIsValid(t *testing.T) {
	signer := newTestSigner(t)

	signer.CompareAgainstDummy("x")
	first := signer.dummyHash
	signer.CompareAgainstDummy("y")

	assert.Equal(t, first, signer.dummyHash, "the same hash serves every call")
	match, err := signer.CompareCredential(signer.dummyHash, "x")
	assert.NoError(t, err, "it parses as an Argon2id hash")
	assert.False(t, match, "and it matches no credential a caller can present")
}

func TestJWTSigner_TheFallbackDummyHashIsValidToo(t *testing.T) {
	match, err := newTestSigner(t).CompareCredential(fallbackDummyHash, "x")

	assert.NoError(t, err)
	assert.False(t, match)
}

func TestJWTSigner_CompareAgainstDummyIsSafeConcurrently(t *testing.T) {
	signer := newTestSigner(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signer.CompareAgainstDummy("x")
		}()
	}
	wg.Wait()

	assert.NotEmpty(t, signer.dummyHash)
}

// fillHashSlots takes every slot, as if that many hashes were running, and returns what frees them again.
func fillHashSlots(signer *JWTSigner) (release func()) {
	n := cap(signer.hashSlots)
	for range n {
		signer.hashSlots <- struct{}{}
	}
	return func() {
		for range n {
			<-signer.hashSlots
		}
	}
}

func TestJWTSigner_AFullNodeAnswersBusyInsteadOfQueueingForever(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(2, 50*time.Millisecond)
	hash, err := signer.HashCredential("pw")
	require.NoError(t, err)
	release := fillHashSlots(signer)
	defer release()

	start := time.Now()
	_, hashErr := signer.HashCredential("another")
	match, cmpErr := signer.CompareCredential(hash, "pw")

	assert.ErrorIs(t, hashErr, port.ErrBusy)
	assert.ErrorIs(t, cmpErr, port.ErrBusy)
	assert.False(t, match, "a busy node gives no verdict, and certainly not a yes")
	assert.Less(t, time.Since(start), time.Second, "the wait is bounded")
}

func TestJWTSigner_ARequestThatWaitsGetsTheSlotWhenOneFreesUp(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(1, 5*time.Second)
	release := fillHashSlots(signer)
	done := make(chan error, 1)
	go func() {
		_, err := signer.HashCredential("pw")
		done <- err
	}()

	time.Sleep(50 * time.Millisecond) // it is waiting
	release()

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting request was not served after a slot was freed")
	}
}

// Every path gives its slot back, or the node would run out of them one by one.
func TestJWTSigner_SlotsAreGivenBack(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(1, 50*time.Millisecond)
	hash, err := signer.HashCredential("pw")
	require.NoError(t, err)

	_, _ = signer.CompareCredential(hash, "pw")
	_, _ = signer.CompareCredential(hash, "wrong")
	_, _ = signer.CompareCredential("not-a-hash", "pw") // fails inside the library
	signer.CompareAgainstDummy("x")

	assert.Zero(t, len(signer.hashSlots), "no slot is still held")
}

func TestJWTSigner_NeverMoreHashesThanSlotsRunAtOnce(t *testing.T) {
	const slots = 2
	signer := newTestSigner(t).WithHashLimit(slots, 30*time.Second)
	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !signer.acquireHashSlot() {
				return
			}
			defer signer.releaseHashSlot()
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
		}()
	}
	wg.Wait()

	assert.LessOrEqual(t, int(peak.Load()), slots)
	assert.Equal(t, int32(slots), peak.Load(), "and the slots are used")
}

// The dummy comparison adds load to answer a refusal; on a node that is full it is skipped rather than queued.
func TestJWTSigner_TheDummyComparisonIsSkippedOnAFullNode(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(1, 20*time.Millisecond)
	signer.CompareAgainstDummy("warm up") // makes the dummy hash while a slot is free
	release := fillHashSlots(signer)
	defer release()

	start := time.Now()
	signer.CompareAgainstDummy("x")

	assert.Less(t, time.Since(start), time.Second)
}

func TestJWTSigner_ALimitThatMakesNoSenseFallsBackToTheDefault(t *testing.T) {
	signer := newTestSigner(t).WithHashLimit(0, 0)

	assert.Equal(t, DefaultHashConcurrency(), cap(signer.hashSlots))
	assert.Equal(t, DefaultHashWait, signer.hashWait)
	assert.GreaterOrEqual(t, DefaultHashConcurrency(), 2)
}
