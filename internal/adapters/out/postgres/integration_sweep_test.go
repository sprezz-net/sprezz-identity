package postgres

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ended sums the counts of a sweep by tenant and reason.
func ended(sweep []port.ExpiredSessions) map[uuid.UUID]map[string]int64 {
	out := map[uuid.UUID]map[string]int64{}
	for _, e := range sweep {
		if out[e.TenantID] == nil {
			out[e.TenantID] = map[string]int64{}
		}
		out[e.TenantID][e.Reason] += e.Count
	}
	return out
}

// saveSessionEnding saves a signed-in session of a tenant whose deadlines are given, relative to now.
func saveSessionEnding(t *testing.T, s *PostgresStorage, tn seededTenant, user uuid.UUID, name string, expiresIn, idleIn time.Duration) {
	t.Helper()
	now := time.Now().UTC()
	session := newTestSSOSession(tn, user, now)
	session.ExpiresAt, session.IdleExpiresAt = now.Add(expiresIn), now.Add(idleIn)
	require.NoError(t, s.SaveSSOSession(context.Background(), session, hashOf(name)))
}

// The sweep removes the sessions past a deadline and says how many of each kind each tenant lost, and the rest stay.
func TestIntegration_TheSweepCountsTheSessionsThatEndedPerTenantAndReason(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	acme := seedTenant(t, s, "sweep-a.example.com", false)
	globex := seedTenant(t, s, "sweep-b.example.com", false)
	userA, userG := seedUser(t, s, acme, "alice"), seedUser(t, s, globex, "gina")
	saveSessionEnding(t, s, acme, userA.ID, "a-abs-1", -time.Hour, time.Hour)
	saveSessionEnding(t, s, acme, userA.ID, "a-abs-2", -time.Hour, time.Hour)
	saveSessionEnding(t, s, acme, userA.ID, "a-idle", time.Hour, -time.Minute)
	saveSessionEnding(t, s, acme, userA.ID, "a-both", -time.Minute, -time.Minute)
	saveSessionEnding(t, s, acme, userA.ID, "a-live", time.Hour, time.Hour)
	saveSessionEnding(t, s, globex, userG.ID, "g-idle", time.Hour, -time.Minute)
	pending := newPendingSSOSession(acme, time.Now().UTC().Add(-time.Hour))
	require.NoError(t, s.SaveSSOSession(ctx, pending, hashOf("a-pending")))

	sweep, err := s.SweepExpiredSSOSessions(ctx)

	require.NoError(t, err)
	assert.Equal(t, map[uuid.UUID]map[string]int64{
		acme.id:   {model.SessionExpiredAbsolute: 3, model.SessionExpiredIdle: 1},
		globex.id: {model.SessionExpiredIdle: 1},
	}, ended(sweep), "a session past both deadlines is absolute, and a pending session is not counted")
	for _, e := range sweep {
		assert.Contains(t, []string{"sweep-a.example.com", "sweep-b.example.com"}, e.TenantDomain)
	}
	var left int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT count(*) FROM sso_sessions`).Scan(&left))
	assert.Equal(t, 1, left, "only the live session is left, and the pending one was removed too")

	again, err := s.SweepExpiredSSOSessions(ctx)
	require.NoError(t, err)
	assert.Empty(t, again, "a session is counted once")
}

// Two nodes that sweep at the same moment count each session once between them.
func TestIntegration_TwoSweepsAtOnceCountEachSessionOnce(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tn := seedTenant(t, s, "sweep-race.example.com", false)
	user := seedUser(t, s, tn, "alice")
	const sessions = 40
	for i := range sessions {
		saveSessionEnding(t, s, tn, user.ID, "race-"+strconv.Itoa(i), -time.Hour, time.Hour)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var total int64
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sweep, err := s.SweepExpiredSSOSessions(ctx)
			assert.NoError(t, err)
			mu.Lock()
			defer mu.Unlock()
			for _, e := range sweep {
				total += e.Count
			}
		}()
	}
	wg.Wait()

	assert.Equal(t, int64(sessions), total, "every session was counted, and by one sweep only")
}

// Nothing to sweep is nothing to say.
func TestIntegration_ASweepWithNothingExpiredSaysNothing(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tn := seedTenant(t, s, "sweep-none.example.com", false)
	user := seedUser(t, s, tn, "alice")
	saveSessionEnding(t, s, tn, user.ID, "open", time.Hour, time.Hour)

	sweep, err := s.SweepExpiredSSOSessions(ctx)

	require.NoError(t, err)
	assert.Empty(t, sweep)
}
