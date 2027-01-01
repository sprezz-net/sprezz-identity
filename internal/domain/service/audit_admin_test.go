package service

import (
	"context"
	"errors"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var adminTestTenant = &model.Tenant{ID: uuid.New(), Domain: "acme.example.com", Name: "Acme"}

func adminChangeOf(actor port.AdminActor) adminChange {
	return adminChange{
		kind: model.ApplicationUpdatedEvent, tenant: adminTestTenant, actor: actor,
		target:  port.AuditTarget{Kind: "application", ID: "shop"},
		changes: changedAttributes([3]string{"name", "Shop", "Web shop"}, [3]string{"enabled", "true", "true"}),
	}
}

// The event says who did it, in whose trail, what it was done to and what changed, and leaves out what did not change.
func TestAdminChange_TheEventSaysWhoWhatAndWhichAttributesChanged(t *testing.T) {
	actor := port.UserActor(adminTestTenant.ID, uuid.New(), "local")

	e := adminChangeOf(actor).event()

	assert.Equal(t, model.ApplicationUpdatedEvent, e.Type)
	assert.Equal(t, adminTestTenant.ID, e.TenantID)
	assert.Equal(t, "acme.example.com", e.TenantDomain)
	assert.Equal(t, model.AuditActorUser, e.Actor.Kind)
	assert.Equal(t, actor.ID, e.Actor.ID)
	assert.Equal(t, "application", e.Target.Kind)
	assert.Equal(t, "shop", e.Target.ID)
	require.Len(t, e.Changes, 1, "the attribute that stayed the same is not a change")
	assert.Equal(t, model.AttributeChange{Attribute: "name", Old: "Shop", New: "Web shop"}, e.Changes[0])
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
}

// A platform operator is a profile of the tenant, provisioned when they signed in through admin-sso. The event says so, so that a
// tenant can tell the platform from its own administrators.
func TestAdminChange_TheEventSaysWhichProviderThePersonSignedInThrough(t *testing.T) {
	operator := port.UserActor(adminTestTenant.ID, uuid.New(), "admin-sso")
	own := port.UserActor(adminTestTenant.ID, uuid.New(), "local")

	assert.Equal(t, "admin-sso", adminChangeOf(operator).event().Details["via"])
	assert.Equal(t, "local", adminChangeOf(own).event().Details["via"])
	assert.NotContains(t, adminChangeOf(port.ClientActor(adminTestTenant.ID, "ci")).event().Details, "via", "a client did not sign in")
}

// The system tenant changing another tenant is an actor of one tenant acting on another, and the event names the actor's tenant.
func TestAdminChange_AnActorOfAnotherTenantIsNamedInTheEvent(t *testing.T) {
	platform := uuid.New()

	crossing := adminChangeOf(port.UserActor(platform, uuid.New(), "local")).event()
	inside := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local")).event()

	assert.Equal(t, platform.String(), crossing.Details["actor_tenant"])
	assert.NotContains(t, inside.Details, "actor_tenant")
	assert.Equal(t, adminTestTenant.ID, crossing.TenantID, "the event is in the trail of the tenant that was changed")
}

// What the caller handed over as details is kept next to what the helper adds, and the caller's map is not changed.
func TestAdminChange_TheDetailsOfTheCallerAreKeptAndItsMapIsNotChanged(t *testing.T) {
	details := map[string]string{"group": "web"}
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))
	change.details = details

	e := change.event()

	assert.Equal(t, "web", e.Details["group"])
	assert.Equal(t, "local", e.Details["via"])
	assert.Equal(t, map[string]string{"group": "web"}, details)
}

// A value of a sensitive attribute never reaches the trail, even when a caller hands it over.
func TestAdminChange_ThePasswordOfAnAttributeNeverReachesTheTrail(t *testing.T) {
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))
	change.changes = []model.AttributeChange{attributeChange("client_secret", "old-secret-value", "new-secret-value")}

	sanitized := change.event().Sanitized()

	require.Len(t, sanitized.Changes, 1)
	assert.Empty(t, sanitized.Changes[0].Old)
	assert.Empty(t, sanitized.Changes[0].New)
	assert.True(t, sanitized.Changes[0].Redacted)
}

// After the change: a sink that fails does not fail the change, and a missing sink is fine.
func TestAdminChange_PublishingAfterTheChangeNeverFailsTheChange(t *testing.T) {
	sink := &failingSink{err: errors.New("store is down")}
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))

	assert.NotPanics(t, func() { publishAdminChange(context.Background(), sink, change) })
	assert.NotPanics(t, func() { publishAdminChange(context.Background(), nil, change) })
	assert.Equal(t, 1, sink.tried)
}

// In the transaction of the change the event is written by the storage of the transaction, and a storage that cannot keep it
// refuses the change. The event is marked as stored so that the publisher of the process only logs it.
func TestAdminChange_AnEventWrittenInTheTransactionIsStoredAndMarkedSoThatOnlyTheLogGetsItAgain(t *testing.T) {
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))
	store := &txStore{}

	event, err := appendAdminChange(context.Background(), store, change)

	require.NoError(t, err)
	require.Len(t, store.events, 1)
	assert.Equal(t, event.EventID, store.events[0].EventID)
	assert.NotEqual(t, uuid.Nil, event.EventID)
	assert.False(t, event.OccurredAt.IsZero())
	assert.True(t, event.Persisted, "the publisher of the process must not write it a second time")
	assert.False(t, store.events[0].Persisted, "what is stored is the event, and the flag is about the publisher")
}

func TestAdminChange_AStoreThatRefusesTheEventRefusesTheChange(t *testing.T) {
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))

	_, err := appendAdminChange(context.Background(), &txStore{err: errors.New("store is down")}, change)

	require.ErrorContains(t, err, "store is down")
	assert.ErrorContains(t, err, "the change was undone")
}

func TestAdminChange_AStorageThatCannotKeepAuditEventsRefusesTheChange(t *testing.T) {
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))

	_, err := appendAdminChange(context.Background(), portStorageOnly{}, change)

	assert.ErrorIs(t, err, errAuditStoreUnavailable)
}

// What was written in the transaction is given to the publisher after the commit, and the publisher that keeps events leaves it
// alone: the log has it, the table has it once.
func TestAdminChange_TheLogGetsWhatTheTransactionStoredAndTheStorePublisherDoesNot(t *testing.T) {
	sink := &recordingEvent{}
	event, err := appendAdminChange(context.Background(), &txStore{}, adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local")))
	require.NoError(t, err)

	logAdminChange(context.Background(), sink, event)

	logged := sink.only(t, model.ApplicationUpdatedEvent)
	assert.True(t, logged.Persisted)
	assert.Equal(t, event.EventID, logged.EventID, "the same event, with the id it was stored with")
}

// txStore is the storage of a transaction that keeps audit events.
type txStore struct {
	port.Storage
	events []port.AuditEvent
	err    error
}

func (s *txStore) AppendAuditEvent(_ context.Context, e port.AuditEvent) error {
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, e)
	return nil
}

func (s *txStore) ListAuditEvents(context.Context, port.AuditQuery) ([]port.AuditEvent, error) {
	return nil, nil
}

// portStorageOnly is a storage that is not an audit store.
type portStorageOnly struct{ port.Storage }

// failingSink refuses every event.
type failingSink struct {
	err   error
	tried int
}

func (f *failingSink) Publish(context.Context, port.AuditEvent) error {
	f.tried++
	return f.err
}
