package crypto

import (
	"fmt"
	"runtime"
	"time"

	"sprezz-identity/internal/domain/port"

	"github.com/alexedwards/argon2id"
)

// DefaultHashWait is how long a request waits for a free slot to hash a password before it is told the server is busy.
const DefaultHashWait = 2 * time.Second

// DefaultHashConcurrency is how many password hashes run at once when nothing is configured: one per CPU, and at least
// two, so a single slow request never blocks every other.
func DefaultHashConcurrency() int {
	return max(2, runtime.NumCPU())
}

// WithHashLimit sets how many password hashes may run at once (each takes 64 MiB) and how long a request waits for one.
// Call it before the signer serves requests.
func (s *JWTSigner) WithHashLimit(concurrent int, wait time.Duration) *JWTSigner {
	if concurrent < 1 {
		concurrent = DefaultHashConcurrency()
	}
	if wait <= 0 {
		wait = DefaultHashWait
	}
	s.hashSlots, s.hashWait = make(chan struct{}, concurrent), wait
	return s
}

// acquireHashSlot waits for room to run one hash. It reports false when none came free in time: the server is busy, and
// piling more work on it would only make every request slower.
func (s *JWTSigner) acquireHashSlot() bool {
	timer := time.NewTimer(s.hashWait)
	defer timer.Stop()
	select {
	case s.hashSlots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (s *JWTSigner) releaseHashSlot() { <-s.hashSlots }

// HashCredential wraps the secure cryptographic hashing algorithm
// Overrode library defaults to strictly enforce §3.3 spec compliance (t=3, m=65536, p=2). It returns port.ErrBusy when
// the node is already hashing as much as it allows.
func (s *JWTSigner) HashCredential(secret string) (string, error) {
	if !s.acquireHashSlot() {
		return "", port.ErrBusy
	}
	defer s.releaseHashSlot()

	customParams := &argon2id.Params{
		Memory:      65536, // 64MB memory profile requirement
		Iterations:  3,     // t=3 iterations execution threshold
		Parallelism: 2,     // p=2 concurrent execution threads
		SaltLength:  16,    // 16-byte cryptographically secure entropy salt
		KeyLength:   32,    // 32-byte final output hash length
	}

	hash, err := argon2id.CreateHash(secret, customParams)
	if err != nil {
		return "", fmt.Errorf("crypto: argon2id computation failed: %w", err)
	}
	return hash, nil
}

// CompareCredential validates incoming client request string metrics. It returns port.ErrBusy, and no verdict, when the
// node is already hashing as much as it allows.
func (s *JWTSigner) CompareCredential(hashedSecret, plainSecret string) (bool, error) {
	if !s.acquireHashSlot() {
		return false, port.ErrBusy
	}
	defer s.releaseHashSlot()
	return argon2id.ComparePasswordAndHash(plainSecret, hashedSecret)
}

// fallbackDummyHash is only used when a hash cannot be made (the system random source failed). It is a valid Argon2id
// hash with the parameters of HashCredential, so the comparison still costs the same.
const fallbackDummyHash = "$argon2id$v=19$m=65536,t=3,p=2$NDg4bVUzcmM2M1NxM2I0Yg$d2U4M3I2M3FzYTQ4OG11M3JjNjNzcTNidDRi"

// CompareAgainstDummy performs the work of CompareCredential against a hash that matches nothing. The hash is made with
// the same parameters as every real one, so a refusal that did not reach a stored hash costs the same as one that did.
func (s *JWTSigner) CompareAgainstDummy(plainSecret string) {
	s.dummyOnce.Do(func() {
		hash, err := s.HashCredential("dummy-credential-that-matches-nothing")
		if err != nil {
			hash = fallbackDummyHash
		}
		s.dummyHash = hash
	})
	// When the node is busy the wait for a slot has already made this refusal slow, and more work would only add to the
	// load: the comparison is skipped.
	if !s.acquireHashSlot() {
		return
	}
	defer s.releaseHashSlot()
	_, _ = argon2id.ComparePasswordAndHash(plainSecret, s.dummyHash)
}
