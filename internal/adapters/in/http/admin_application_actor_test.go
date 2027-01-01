package http

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every change of an application, a profile or a group that the console makes says who made it: the administrator who is signed in,
// of the tenant whose console it is. The use case refuses a command without one, so a route that forgot it would be a route that
// cannot be used; this test makes the failure say which.
func TestAdminConsole_EveryChangeOfAnApplicationOrProviderCarriesTheSignedInAdministratorAsTheActor(t *testing.T) {
	f := newPagesFixture(t)
	wantActor := func(t *testing.T, actor port.AdminActor) {
		t.Helper()
		assert.Equal(t, f.userID.String(), actor.ID, "the administrator who is signed in")
		assert.Equal(t, model.AuditActorUser, actor.Kind)
		assert.Equal(t, f.tenantID, actor.TenantID, "of the tenant whose console it is")
	}
	group, profile := testGroup(), testProfile()
	f.stubGroupPage(group, nil)
	f.stubProfilePage(profile, nil)
	f.stubApplicationPage(testApplication(group.ID, profile.ID))

	f.apps.PatchGroupMock.Set(func(_ context.Context, cmd port.PatchGroupCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.apps.PatchProfileMock.Set(func(_ context.Context, cmd port.PatchProfileCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.apps.UpdateApplicationMock.Set(func(_ context.Context, cmd port.UpdateApplicationCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.apps.DeleteGroupMock.Set(func(_ context.Context, cmd port.DeleteGroupCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.apps.DeleteProfileMock.Set(func(_ context.Context, cmd port.DeleteProfileCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.apps.DeleteApplicationMock.Set(func(_ context.Context, cmd port.DeleteApplicationCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.apps.ResetApplicationSecretMock.Set(func(_ context.Context, cmd port.ResetApplicationSecretCommand) error {
		wantActor(t, cmd.Actor)
		return cmd.OnDelivery("a-new-secret")
	})

	idp := testIDP()
	f.stubIDPPage(idp, model.IdentityProviderUsage{})
	f.idps.PatchIdentityProviderMock.Set(func(_ context.Context, cmd port.PatchIdentityProviderCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.idps.DeleteIdentityProviderMock.Set(func(_ context.Context, cmd port.DeleteIdentityProviderCommand) error {
		wantActor(t, cmd.Actor)
		return nil
	})
	f.idps.CreateIdentityProviderMock.Set(func(_ context.Context, cmd port.CreateIdentityProviderCommand) (*model.IdentityProvider, error) {
		wantActor(t, cmd.Actor)
		p := cmd.Provider
		p.ID = uuid.New()
		return &p, nil
	})
	idpPath := "/admin/idps/" + idp.ID.String()

	groupPath := "/admin/applications/groups/" + group.ID.String()
	profilePath := "/admin/applications/profiles/" + profile.ID.String()
	appPath := "/admin/applications/" + testApplication(group.ID, profile.ID).Application.ClientID
	routes := []struct {
		name, method, path string
		form               url.Values
	}{
		{"save a group section", http.MethodPut, groupPath + "/general", url.Values{"group_name": {"renamed"}, "is_enabled": {"true"}}},
		{"save a profile section", http.MethodPut, profilePath + "/general", url.Values{"profile_name": {"renamed"}, "is_enabled": {"true"}}},
		{"save an application section", http.MethodPut, appPath + "/general", url.Values{"application_name": {"renamed"}}},
		{"rotate a secret", http.MethodPost, appPath + "/reset-secret", url.Values{}},
		{"save an identity provider section", http.MethodPut, idpPath + "/general", url.Values{"name": {"renamed"}, "enabled": {"true"}}},
		{"delete an identity provider", http.MethodDelete, idpPath, url.Values{"confirmation": {idp.Alias}}},
		{"create an identity provider", http.MethodPost, "/admin/idps", url.Values{"alias": {"partner"}, "name": {"Partner"}, "idp_type": {model.OpenIDConnectIDPType}, "partition_id": {"1"}, "discovery_endpoint": {"https://idp.example.com/.well-known/openid-configuration"}, "client_id": {"c"}}},
		{"delete a group", http.MethodDelete, groupPath, url.Values{"confirmation": {group.GroupName}}},
		{"delete a profile", http.MethodDelete, profilePath, url.Values{"confirmation": {profile.ProfileName}}},
		{"delete an application", http.MethodDelete, appPath, url.Values{"confirmation": {testApplication(group.ID, profile.ID).Application.ClientID}}},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			rec := f.do(route.method, route.path, route.form, htmx())
			require.Less(t, rec.Code, http.StatusInternalServerError)
		})
	}
	// Each route reached its use case once: a route that answered with an error before the call would have passed the loop above.
	assert.EqualValues(t, 1, f.apps.PatchGroupAfterCounter(), "group section")
	assert.EqualValues(t, 1, f.apps.PatchProfileAfterCounter(), "profile section")
	assert.EqualValues(t, 1, f.apps.UpdateApplicationAfterCounter(), "application section")
	assert.EqualValues(t, 1, f.apps.ResetApplicationSecretAfterCounter(), "secret rotation")
	assert.EqualValues(t, 1, f.apps.DeleteGroupAfterCounter(), "group deletion")
	assert.EqualValues(t, 1, f.apps.DeleteProfileAfterCounter(), "profile deletion")
	assert.EqualValues(t, 1, f.apps.DeleteApplicationAfterCounter(), "application deletion")
	assert.EqualValues(t, 1, f.idps.PatchIdentityProviderAfterCounter(), "provider section")
	assert.EqualValues(t, 1, f.idps.DeleteIdentityProviderAfterCounter(), "provider deletion")
	assert.EqualValues(t, 1, f.idps.CreateIdentityProviderAfterCounter(), "provider creation")
}

// A request that reaches a use case without a verified administrator must not be turned into an anonymous change: the handler
// hands over the empty actor, and the use case refuses it. This is the handler half of that.
func TestApplicationConsole_TheCreateFormsCarryTheActorToo(t *testing.T) {
	f := newPagesFixture(t)
	var group port.CreateGroupCommand
	f.apps.CreateGroupMock.Set(func(_ context.Context, cmd port.CreateGroupCommand) (*model.ApplicationGroup, error) {
		group = cmd
		return &model.ApplicationGroup{ID: uuid.New(), GroupName: cmd.GroupName}, nil
	})
	f.apps.CreateProfileMock.Set(func(_ context.Context, cmd port.CreateProfileCommand) (*model.ApplicationProfile, error) {
		assert.Equal(t, f.userID.String(), cmd.Actor.ID)
		p := testProfile()
		return &p, nil
	})

	f.do(http.MethodPost, "/admin/applications/groups", url.Values{"group_name": {"partners"}, "allowed_idps": {uuid.NewString()}}, htmx())
	f.do(http.MethodPost, "/admin/applications/profiles", url.Values{"profile_name": {"strict"}, "token_endpoint_auth_method": {"client_secret_post"}}, htmx())

	assert.Equal(t, f.userID.String(), group.Actor.ID)
	assert.Equal(t, f.tenantID, group.Actor.TenantID)
}
