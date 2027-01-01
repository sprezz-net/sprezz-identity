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

func (w *appEvents) patchGroup(section port.GroupSection, fill func(*port.PatchGroupCommand)) error {
	cmd := port.PatchGroupCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: w.group.ID, Section: section}
	fill(&cmd)
	return w.svc.PatchGroup(context.Background(), cmd)
}

// Where a code is sent is what a takeover of the flow changes: a new redirect address is written in the transaction with its event,
// which lists the old and the new addresses.
func TestGroupEvents_ANewRedirectAddressIsRecordedInTheTransaction(t *testing.T) {
	w := newAppEvents(t)

	require.NoError(t, w.patchGroup(port.GroupSectionRedirects, func(c *port.PatchGroupCommand) {
		c.RedirectURIs = []string{"https://app.example.com/cb", "https://evil.example.com/cb"}
		c.DefaultRedirectURI = "https://app.example.com/cb"
	}))

	stored := w.trailOf(t, model.ApplicationGroupUpdatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, w.group.ID.String(), stored[0].Target.ID)
	assert.Equal(t, []model.AttributeChange{{
		Attribute: "redirect_uris", Old: "https://app.example.com/cb", New: "https://app.example.com/cb https://evil.example.com/cb",
	}}, stored[0].Changes)
}

// A change of the redirect addresses is not made when it cannot be recorded, and the stored group is the one it was.
func TestGroupEvents_ARedirectChangeIsRefusedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newAppEvents(t)
	w.failAudit()

	err := w.patchGroup(port.GroupSectionRedirects, func(c *port.PatchGroupCommand) {
		c.RedirectURIs = []string{"https://evil.example.com/cb"}
		c.DefaultRedirectURI = "https://evil.example.com/cb"
	})

	require.ErrorIs(t, err, errAuditTrailDown)
	stored, getErr := w.storage.GetApplicationGroupByID(context.Background(), w.tenant.ID, w.group.ID)
	require.NoError(t, getErr)
	assert.Equal(t, w.group.RedirectURIs, stored.RedirectURIs, "the addresses are the ones they were")
}

// The logout addresses are as sensitive as the redirect ones, and the scopes are routine: recorded after they are saved.
func TestGroupEvents_LogoutAddressesAreStrictAndScopesAreRoutine(t *testing.T) {
	w := newAppEvents(t)

	require.NoError(t, w.patchGroup(port.GroupSectionLogout, func(c *port.PatchGroupCommand) {
		c.PostLogoutRedirectURIs = []string{"https://app.example.com/bye", "https://other.example.com/bye"}
	}))
	assert.Len(t, w.trailOf(t, model.ApplicationGroupUpdatedEvent), 1, "a logout address is written with its event")

	require.NoError(t, w.patchGroup(port.GroupSectionScopes, func(c *port.PatchGroupCommand) {
		c.AllowedScopes, c.DefaultScopes = []string{"openid", "email"}, []string{"openid"}
	}))
	assert.Len(t, w.trailOf(t, model.ApplicationGroupUpdatedEvent), 1, "a scope is not")
	require.Len(t, w.events.ofType(model.ApplicationGroupUpdatedEvent), 2, "but it is published")
}

// A save that changes nothing is not an event.
func TestGroupEvents_ASaveThatChangesNothingIsNotAnEvent(t *testing.T) {
	w := newAppEvents(t)

	require.NoError(t, w.patchGroup(port.GroupSectionGeneral, func(c *port.PatchGroupCommand) {
		c.GroupName, c.IsEnabled = w.group.GroupName, w.group.IsEnabled
	}))

	assert.Empty(t, w.events.published)
	assert.Empty(t, w.trail(t))
}

func TestGroupEvents_CreatingAndDeletingAGroupAreRecorded(t *testing.T) {
	w := newAppEvents(t)

	created, err := w.svc.CreateGroup(context.Background(), port.CreateGroupCommand{
		Actor: w.actor, TenantID: w.tenant.ID, GroupName: "partners", RedirectURIs: []string{"https://p.example.com/cb"},
		AllowedScopes: []string{"openid"}, DefaultScopes: []string{"openid"}, AllowedIDPIDs: []uuid.UUID{w.sso.ID},
	})
	require.NoError(t, err)
	made := w.events.ofType(model.ApplicationGroupCreatedEvent)
	require.Len(t, made, 1)
	assert.Equal(t, created.ID.String(), made[0].Target.ID)
	assert.Equal(t, "https://p.example.com/cb", made[0].Details["redirect_uris"])

	require.NoError(t, w.svc.DeleteGroup(context.Background(), port.DeleteGroupCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: created.ID}))
	gone := w.trailOf(t, model.ApplicationGroupDeletedEvent)
	require.Len(t, gone, 1, "a deletion is written with its event")
	assert.Equal(t, model.AuditSeverityWarning, gone[0].Severity)
	assert.Equal(t, "partners", gone[0].Details["name"])
}

func TestGroupEvents_AGroupIsNotDeletedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newAppEvents(t)
	w.failAudit()

	err := w.svc.DeleteGroup(context.Background(), port.DeleteGroupCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: w.group.ID})

	require.ErrorIs(t, err, errAuditTrailDown)
	_, getErr := w.storage.GetApplicationGroupByID(context.Background(), w.tenant.ID, w.group.ID)
	assert.NoError(t, getErr, "it is still there")
}
