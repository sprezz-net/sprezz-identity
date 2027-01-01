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

// In the transaction of the change: the error of the sink is returned, so that the change is undone.
func TestAdminChange_PublishingInTheTransactionReturnsTheFailureSoTheChangeIsUndone(t *testing.T) {
	change := adminChangeOf(port.UserActor(adminTestTenant.ID, uuid.New(), "local"))

	err := publishAdminChangeIn(context.Background(), &failingSink{err: errors.New("store is down")}, change)
	require.ErrorContains(t, err, "store is down")

	sink := &recordingEvent{}
	require.NoError(t, publishAdminChangeIn(context.Background(), sink, change))
	e := sink.only(t, model.ApplicationUpdatedEvent)
	assert.NotEqual(t, uuid.Nil, e.EventID, "the event has an id, as every published event has")
	assert.NoError(t, publishAdminChangeIn(context.Background(), nil, change), "without a sink there is nothing to keep")
}

// failingSink refuses every event.
type failingSink struct {
	err   error
	tried int
}

func (f *failingSink) Publish(context.Context, port.AuditEvent) error {
	f.tried++
	return f.err
}
