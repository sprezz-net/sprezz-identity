package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// janitorWorld is the janitor over the in-memory store, with two tenants that have sessions in every state.
type janitorWorld struct {
	janitor *SessionJanitor
	storage *memory.Storage
	sink    *recordingEvent
	acme    model.Tenant
	globex  model.Tenant
}

func newJanitorWorld(t *testing.T) *janitorWorld {
	t.Helper()
	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	sink := &recordingEvent{}
	w := &janitorWorld{storage: storage, sink: sink, janitor: NewSessionJanitor(storage, clock).WithEvent(sink)}
	w.acme = w.addTenant(t, "acme.example.com")
	w.globex = w.addTenant(t, "globex.example.com")
	return w
}

func (w *janitorWorld) addTenant(t *testing.T, domain string) model.Tenant {
	t.Helper()
	tenant := model.Tenant{ID: uuid.New(), Name: domain, Domain: domain, IsActive: true}
	require.NoError(t, w.storage.CreateTenant(context.Background(), tenant))
	return tenant
}

// session saves a session of a tenant that is in the given state and ends at the given times, relative to now.
func (w *janitorWorld) session(t *testing.T, tenant model.Tenant, state model.SSOSessionState, expires, idle time.Duration) {
	t.Helper()
	now := time.Now()
	id := uuid.New()
	s := model.SSOSession{
		ID: id, TenantID: tenant.ID, PartitionID: 1, State: state, AuthTime: now, CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(expires), IdleExpiresAt: now.Add(idle),
	}
	if state == model.SSOSessionActive {
		s.UserProfileID = uuid.New()
	}
	require.NoError(t, w.storage.SaveSSOSession(context.Background(), s, id[:]))
}

func (w *janitorWorld) expired() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, e := range w.sink.ofTypeIn(model.SessionExpiredEvent) {
		out[e.TenantDomain+"/"+e.Reason] = e.Details
	}
	return out
}

// The sessions that ended by time are published as a count per tenant and reason, and never one event for each session.
func TestSessionJanitor_TheSessionsThatEndedAreCountedPerTenantAndReason(t *testing.T) {
	w := newJanitorWorld(t)
	for range 3 {
		w.session(t, w.acme, model.SSOSessionActive, -time.Hour, time.Hour) // past its hard limit
	}
	for range 2 {
		w.session(t, w.acme, model.SSOSessionActive, time.Hour, -time.Minute) // idle for too long
	}
	w.session(t, w.globex, model.SSOSessionActive, -time.Minute, -time.Minute) // past both: absolute
	w.session(t, w.acme, model.SSOSessionActive, time.Hour, time.Hour)         // still open

	require.NoError(t, w.janitor.Sweep(context.Background()))

	got := w.expired()
	require.Len(t, got, 3, "one event for each tenant and reason, and none for a session")
	assert.Equal(t, "3", got["acme.example.com/absolute"]["count"])
	assert.Equal(t, "2", got["acme.example.com/idle"]["count"])
	assert.Equal(t, "1", got["globex.example.com/absolute"]["count"], "a session past both deadlines is counted as absolute")
	assert.Len(t, w.sink.ofTypeIn(model.SessionExpiredEvent), 3)
}

// The event names the tenant, says it is the system that did it, and is dated honestly.
func TestSessionJanitor_TheEventIsTheSystemsAndSaysWhenItWasSwept(t *testing.T) {
	w := newJanitorWorld(t)
	w.session(t, w.acme, model.SSOSessionActive, -time.Hour, time.Hour)

	require.NoError(t, w.janitor.Sweep(context.Background()))

	e := w.sink.only(t, model.SessionExpiredEvent)
	assert.Equal(t, w.acme.ID, e.TenantID)
	assert.Equal(t, "acme.example.com", e.TenantDomain)
	assert.Equal(t, model.AuditActorSystem, e.Actor.Kind)
	assert.Equal(t, "absolute", e.Reason)
	assert.Equal(t, "2026-10-17T12:00:00Z", e.Details["swept_at"], "the time of the sweep: the trail does not claim to know when each ended")
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, model.AuditRetentionStandard, e.Type.RetentionClass(), "a few a day for a tenant, so it is kept as long as the administration")
}

// A sign-in that was never finished is removed and is not a session that ended.
func TestSessionJanitor_APendingSessionIsRemovedAndNotCounted(t *testing.T) {
	w := newJanitorWorld(t)
	w.session(t, w.acme, model.SSOSessionPending, -time.Hour, -time.Hour)

	require.NoError(t, w.janitor.Sweep(context.Background()))

	assert.Empty(t, w.sink.types())
	again, err := w.storage.SweepExpiredSSOSessions(context.Background())
	require.NoError(t, err)
	assert.Empty(t, again)
}

// A second sweep has nothing left to say: a session is counted once.
func TestSessionJanitor_ASessionIsCountedOnce(t *testing.T) {
	w := newJanitorWorld(t)
	w.session(t, w.acme, model.SSOSessionActive, -time.Hour, time.Hour)

	require.NoError(t, w.janitor.Sweep(context.Background()))
	require.NoError(t, w.janitor.Sweep(context.Background()))

	assert.Len(t, w.sink.ofTypeIn(model.SessionExpiredEvent), 1)
}
