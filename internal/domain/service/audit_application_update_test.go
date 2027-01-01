package service_test

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Switching an application off is recorded in the transaction with the attribute that changed.
func TestApplicationEvents_ToggleRecordsTheNewState(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)

	off, err := w.svc.ToggleApplicationStatus(context.Background(), port.ToggleApplicationStatusCommand{Actor: w.actor, TenantID: w.tenant.ID, ClientID: "billing"})

	require.NoError(t, err)
	assert.False(t, off.IsEnabled)
	stored := w.trailOf(t, model.ApplicationUpdatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "enabled", Old: "true", New: "false"}}, stored[0].Changes)
}

// A rename is routine and is recorded after it is saved; a new profile changes what the application may do and is written with its
// event. A save that changes nothing is no event.
func TestApplicationEvents_UpdatesAreRecordedAccordingToWhatTheyChange(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)
	update := func(name string, profile uuid.UUID) error {
		return w.svc.UpdateApplication(context.Background(), port.UpdateApplicationCommand{
			Actor: w.actor, TenantID: w.tenant.ID, ClientID: "billing", ApplicationName: name, ProfileID: profile, GroupID: w.group.ID,
		})
	}

	require.NoError(t, update("App billing", w.profile.ID))
	assert.Empty(t, w.events.ofType(model.ApplicationUpdatedEvent), "nothing changed, nothing recorded")

	require.NoError(t, update("Billing", w.profile.ID))
	renamed := w.events.ofType(model.ApplicationUpdatedEvent)
	require.Len(t, renamed, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "name", Old: "App billing", New: "Billing"}}, renamed[0].Changes)
	assert.Empty(t, w.trailOf(t, model.ApplicationUpdatedEvent), "a rename is not written in the transaction")

	require.NoError(t, update("Billing", w.public.ID))
	assert.Len(t, w.trailOf(t, model.ApplicationUpdatedEvent), 1, "a new profile is")
}

// Every change is refused for a command that does not say who acts, and for an actor of another tenant, before anything is read or
// written, and nothing is recorded.
func TestApplicationEvents_EveryChangeNeedsAnActorOfTheTenant(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)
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
			_, createErr := w.svc.CreateApplication(ctx, port.CreateApplicationCommand{Actor: c.actor, TenantID: id, OnDelivery: func(string) error { return nil }})
			assert.ErrorIs(t, createErr, c.want)
			assert.ErrorIs(t, w.svc.UpdateApplication(ctx, port.UpdateApplicationCommand{Actor: c.actor, TenantID: id, ClientID: "billing"}), c.want)
			assert.ErrorIs(t, w.svc.DeleteApplication(ctx, port.DeleteApplicationCommand{Actor: c.actor, TenantID: id, ClientID: "billing"}), c.want)
			_, toggleErr := w.svc.ToggleApplicationStatus(ctx, port.ToggleApplicationStatusCommand{Actor: c.actor, TenantID: id, ClientID: "billing"})
			assert.ErrorIs(t, toggleErr, c.want)
			assert.ErrorIs(t, w.rotateAs(c.actor), c.want)
			_, profileErr := w.svc.CreateProfile(ctx, port.CreateProfileCommand{Actor: c.actor, TenantID: id})
			assert.ErrorIs(t, profileErr, c.want)
			assert.ErrorIs(t, w.svc.UpdateProfile(ctx, port.UpdateProfileCommand{Actor: c.actor, TenantID: id, ID: w.profile.ID}), c.want)
			assert.ErrorIs(t, w.svc.DeleteProfile(ctx, port.DeleteProfileCommand{Actor: c.actor, TenantID: id, ID: w.profile.ID}), c.want)
			assert.ErrorIs(t, w.svc.PatchProfile(ctx, port.PatchProfileCommand{Actor: c.actor, TenantID: id, ID: w.profile.ID}), c.want)
			_, groupErr := w.svc.CreateGroup(ctx, port.CreateGroupCommand{Actor: c.actor, TenantID: id})
			assert.ErrorIs(t, groupErr, c.want)
			assert.ErrorIs(t, w.svc.UpdateGroup(ctx, port.UpdateGroupCommand{Actor: c.actor, TenantID: id, ID: w.group.ID}), c.want)
			assert.ErrorIs(t, w.svc.DeleteGroup(ctx, port.DeleteGroupCommand{Actor: c.actor, TenantID: id, ID: w.group.ID}), c.want)
			assert.ErrorIs(t, w.svc.PatchGroup(ctx, port.PatchGroupCommand{Actor: c.actor, TenantID: id, ID: w.group.ID}), c.want)
		})
	}
	assert.Len(t, w.delivery, 1, "no secret was made for a refused change")
	assert.Empty(t, w.events.published[1:], "and nothing was said about them")
}

func (w *appEvents) rotateAs(actor port.AdminActor) error {
	return w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{
		Actor: actor, TenantID: w.tenant.ID, ClientID: "billing",
		OnDelivery: func(secret string) error { w.delivery = append(w.delivery, secret); return nil },
	})
}
