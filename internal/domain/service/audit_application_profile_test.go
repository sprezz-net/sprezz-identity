package service_test

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (w *appEvents) patchProfile(section port.ProfileSection, fill func(*port.PatchProfileCommand)) error {
	cmd := port.PatchProfileCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: w.profile.ID, Section: section}
	fill(&cmd)
	return w.svc.PatchProfile(context.Background(), cmd)
}

// What a profile decides for every application that uses it is what a downgrade goes through: turning off PKCE is written with its
// event, and the event lists the old and the new value.
func TestProfileEvents_TurningOffPKCEIsRecordedInTheTransaction(t *testing.T) {
	w := newAppEvents(t)
	w.profile.RequirePKCE = true
	require.NoError(t, w.storage.UpdateApplicationProfile(context.Background(), w.tenant.ID, w.profile))

	require.NoError(t, w.patchProfile(port.ProfileSectionAuthentication, func(c *port.PatchProfileCommand) {
		c.TokenEndpointAuthMethod, c.SigningAlgorithm, c.GrantTypes = w.profile.TokenEndpointAuthMethod, w.profile.SigningAlgorithm, w.profile.GrantTypes
		c.RequirePKCE = false
	}))

	stored := w.trailOf(t, model.ApplicationProfileUpdatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "require_pkce", Old: "true", New: "false"}}, stored[0].Changes)
	assert.Equal(t, w.profile.ID.String(), stored[0].Target.ID)
}

func TestProfileEvents_ADowngradeIsRefusedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newAppEvents(t)
	w.profile.RequirePKCE = true
	require.NoError(t, w.storage.UpdateApplicationProfile(context.Background(), w.tenant.ID, w.profile))
	w.failAudit()

	err := w.patchProfile(port.ProfileSectionAuthentication, func(c *port.PatchProfileCommand) {
		c.TokenEndpointAuthMethod, c.SigningAlgorithm, c.GrantTypes = w.profile.TokenEndpointAuthMethod, w.profile.SigningAlgorithm, w.profile.GrantTypes
		c.RequirePKCE = false
	})

	require.ErrorIs(t, err, errAuditTrailDown)
	stored, getErr := w.storage.GetApplicationProfileByID(context.Background(), w.tenant.ID, w.profile.ID)
	require.NoError(t, getErr)
	assert.True(t, stored.RequirePKCE, "PKCE is still required")
}

// A lifetime is routine: recorded after it is saved, with the old and the new duration.
func TestProfileEvents_ALifetimeIsRecordedAfterItIsSaved(t *testing.T) {
	w := newAppEvents(t)

	require.NoError(t, w.patchProfile(port.ProfileSectionLifetimes, func(c *port.PatchProfileCommand) {
		c.AccessTokenLifetime, c.RefreshTokenLifetime, c.IDTokenLifetime = 5*time.Minute, w.profile.RefreshTokenLifetime, w.profile.IDTokenLifetime
	}))

	assert.Empty(t, w.trail(t), "not in the transaction")
	events := w.events.ofType(model.ApplicationProfileUpdatedEvent)
	require.Len(t, events, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "access_token_lifetime", Old: "15m0s", New: "5m0s"}}, events[0].Changes)
}

func TestProfileEvents_CreatingAndDeletingAProfileAreRecorded(t *testing.T) {
	w := newAppEvents(t)
	created, err := w.svc.CreateProfile(context.Background(), port.CreateProfileCommand{
		Actor: w.actor, TenantID: w.tenant.ID, ProfileName: "strict", TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
		GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode}, ResponseTypes: []model.ResponseType{model.ResponseTypeCode},
		SigningAlgorithm: model.AlgRS256, AccessTokenLifetime: 5 * time.Minute, IDTokenLifetime: 5 * time.Minute, RefreshTokenLifetime: time.Hour,
	})
	require.NoError(t, err)
	made := w.events.ofType(model.ApplicationProfileCreatedEvent)
	require.Len(t, made, 1)
	assert.Equal(t, created.ID.String(), made[0].Target.ID)

	require.NoError(t, w.svc.DeleteProfile(context.Background(), port.DeleteProfileCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: created.ID}))
	gone := w.trailOf(t, model.ApplicationProfileDeletedEvent)
	require.Len(t, gone, 1)
	assert.Equal(t, model.AuditSeverityWarning, gone[0].Severity)
	assert.Equal(t, "strict", gone[0].Details["name"])
}

// A refusal leaves no record: a profile that is still in use is not deleted and is not said to be.
func TestProfileEvents_AProfileThatIsInUseIsNotDeletedAndNotRecorded(t *testing.T) {
	w := newAppEvents(t)
	w.create(t, "billing", w.profile)
	w.events.published = nil

	err := w.svc.DeleteProfile(context.Background(), port.DeleteProfileCommand{Actor: w.actor, TenantID: w.tenant.ID, ID: w.profile.ID})

	require.ErrorIs(t, err, port.ErrInUse)
	assert.Empty(t, w.trailOf(t, model.ApplicationProfileDeletedEvent))
	assert.Empty(t, w.events.published)
}
