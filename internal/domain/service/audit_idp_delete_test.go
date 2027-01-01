package service_test

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A name is routine: recorded after it is saved. A save that changes nothing is no event.
func TestIdentityProviderEvents_RoutineChangesAreRecordedAfterTheSave(t *testing.T) {
	w := newIDPEvents(t)

	require.NoError(t, w.patch(port.PatchIdentityProviderCommand{Section: port.IDPSectionGeneral, Name: "Renamed", Enabled: w.oidc.Enabled}))
	require.NoError(t, w.patch(port.PatchIdentityProviderCommand{Section: port.IDPSectionGeneral, Name: "Renamed", Enabled: w.oidc.Enabled}))

	events := w.events.ofType(model.IdentityProviderUpdatedEvent)
	require.Len(t, events, 1, "the second save changed nothing")
	assert.Equal(t, []model.AttributeChange{{Attribute: "name", Old: "Corp", New: "Renamed"}}, events[0].Changes)
	assert.Empty(t, w.trail(t, model.IdentityProviderUpdatedEvent), "and the first is not in the transaction")
}

// Switching a provider off, or on, decides who can sign in: it is written with its event.
func TestIdentityProviderEvents_SwitchingAProviderOffIsRecordedInTheTransaction(t *testing.T) {
	w := newIDPEvents(t)

	require.NoError(t, w.patch(port.PatchIdentityProviderCommand{Section: port.IDPSectionGeneral, Name: w.oidc.Name, Enabled: false}))

	stored := w.trail(t, model.IdentityProviderUpdatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "enabled", Old: "true", New: "false"}}, stored[0].Changes)
}

// Removing a provider ends what the users were granted through it, whoever they are, and is recorded as a warning, in one
// transaction. What they were granted through another provider stays.
func TestIdentityProviderEvents_ADeletedProviderTakesItsGrantsAndIsRecorded(t *testing.T) {
	w := newIDPEvents(t)
	other := storedOIDC()
	other.ID, other.Alias, other.TenantID, other.PartitionID = uuid.New(), "other", w.tenant.ID, w.oidc.PartitionID
	require.NoError(t, w.storage.CreateIdentityProvider(context.Background(), w.tenant.ID, other))
	w.grant(t, w.oidc.ID, "alice")
	w.grant(t, w.oidc.ID, "bob")
	w.grant(t, other.ID, "alice")

	require.NoError(t, w.svc.DeleteIdentityProvider(context.Background(), port.DeleteIdentityProviderCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: w.oidc.ID}))

	assert.False(t, w.hasGrant(w.oidc.ID, "alice") || w.hasGrant(w.oidc.ID, "bob"), "nobody keeps a token that names the provider")
	assert.True(t, w.hasGrant(other.ID, "alice"), "what came through another provider stays")
	stored := w.trail(t, model.IdentityProviderDeletedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, model.AuditSeverityWarning, stored[0].Severity)
	assert.Equal(t, "corp", stored[0].Details["alias"], "what it was called, because it is gone")
}

func TestIdentityProviderEvents_AProviderIsNotDeletedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newIDPEvents(t)
	w.grant(t, w.oidc.ID, "alice")
	w.failAudit(t, portmock.NewMockClock(time.Now()))

	err := w.svc.DeleteIdentityProvider(context.Background(), port.DeleteIdentityProviderCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: w.oidc.ID})

	require.ErrorIs(t, err, errAuditTrailDown)
	_, getErr := w.storage.GetIdentityProviderByUUID(context.Background(), w.tenant.ID, w.oidc.ID)
	assert.NoError(t, getErr, "the provider is still there")
	assert.True(t, w.hasGrant(w.oidc.ID, "alice"), "and so is what was granted through it, because the whole change was undone")
}

// Every change is refused for a command that does not say who acts, and for an actor of another tenant, before anything is read or
// written, and nothing is recorded.
func TestIdentityProviderEvents_EveryChangeNeedsAnActorOfTheTenant(t *testing.T) {
	w := newIDPEvents(t)
	ctx, id := context.Background(), w.tenant.ID
	cases := map[string]struct {
		actor port.AdminActor
		want  error
	}{
		"nobody":                     {port.AdminActor{}, port.ErrActorRequired},
		"an actor of another tenant": {port.UserActor(uuid.New(), uuid.New(), "local"), port.ErrForbidden},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, createErr := w.svc.CreateIdentityProvider(ctx, port.CreateIdentityProviderCommand{Actor: c.actor, TenantID: id, Provider: w.oidc})
			assert.ErrorIs(t, createErr, c.want)
			_, updateErr := w.svc.UpdateIdentityProvider(ctx, port.UpdateIdentityProviderCommand{Actor: c.actor, TenantID: id, Provider: w.oidc})
			assert.ErrorIs(t, updateErr, c.want)
			assert.ErrorIs(t, w.svc.DeleteIdentityProvider(ctx, port.DeleteIdentityProviderCommand{Actor: c.actor, TenantID: id, ID: w.oidc.ID}), c.want)
			assert.ErrorIs(t, w.svc.PatchIdentityProvider(ctx, port.PatchIdentityProviderCommand{Actor: c.actor, TenantID: id, ID: w.oidc.ID}), c.want)
		})
	}
	assert.Empty(t, w.events.published)
	assert.Empty(t, w.trail(t, model.IdentityProviderDeletedEvent))
}
