package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The applications, groups and profiles of a tenant are what the admin console edits and what the OAuth endpoints read.
// memory_application_test.go asks the same of the memory adapter, which stands in for this one in the service tests.

// appWorld is two tenants, each with a group and a profile, so that what is scoped by tenant can be seen to be.
type appWorld struct {
	s             *PostgresStorage
	a, b          seededTenant
	groupA, profA uuid.UUID
	groupB, profB uuid.UUID
}

const (
	groupAName   = "group-a"
	profileAName = "profile-a"
)

func newAppWorld(t *testing.T) appWorld {
	t.Helper()
	ctx := context.Background()
	s := newIntegrationStorage(t)
	w := appWorld{s: s, a: seedTenant(t, s, "a.apps.example.com", false), b: seedTenant(t, s, "b.apps.example.com", false)}
	ga, pa := testGroupRow(w.a.id, groupAName, false, w.a.localIDP), testProfileRow(w.a.id, profileAName, false)
	gb, pb := testGroupRow(w.b.id, "group-b", false, w.b.localIDP), testProfileRow(w.b.id, "profile-b", false)
	for _, err := range []error{
		s.CreateApplicationGroup(ctx, w.a.id, ga), s.CreateApplicationProfile(ctx, w.a.id, pa),
		s.CreateApplicationGroup(ctx, w.b.id, gb), s.CreateApplicationProfile(ctx, w.b.id, pb),
	} {
		require.NoError(t, err)
	}
	w.groupA, w.profA, w.groupB, w.profB = ga.ID, pa.ID, gb.ID, pb.ID
	return w
}

func (w appWorld) appOf(tn seededTenant, profile, group uuid.UUID, clientID string) model.Application {
	return model.Application{ID: uuid.New(), TenantID: tn.id, ProfileID: profile, GroupID: group, ApplicationName: "App " + clientID, ClientID: clientID, IsEnabled: true}
}

func (w appWorld) appA(clientID string) model.Application {
	return w.appOf(w.a, w.profA, w.groupA, clientID)
}

func (w appWorld) appB(clientID string) model.Application {
	return w.appOf(w.b, w.profB, w.groupB, clientID)
}

func TestIntegration_AnApplicationIsStoredWithItsProfileAndGroupAndBelongsToItsTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	app := w.appA("shop")
	app.IsEnabled = false
	secret := "hash"
	app.ClientSecretHash = &secret
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, app))

	got, profile, group, err := w.s.GetApplicationByClientID(ctx, w.a.id, "shop")

	require.NoError(t, err)
	assert.Equal(t, app.ID, got.ID)
	assert.Equal(t, "App shop", got.ApplicationName)
	assert.False(t, got.IsEnabled, "a disabled application is stored disabled")
	assert.Equal(t, &secret, got.ClientSecretHash)
	assert.Equal(t, profileAName, profile.ProfileName, "with the profile it points at")
	assert.Equal(t, groupAName, group.GroupName, "and its group")
	assert.Equal(t, []uuid.UUID{w.a.localIDP}, group.AllowedIDPIDs)

	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appA("live")))
	live, _, _, err := w.s.GetApplicationByClientID(ctx, w.a.id, "live")
	require.NoError(t, err)
	assert.True(t, live.IsEnabled, "and an enabled one is stored enabled")

	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.b.id, "shop")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound, "another tenant does not see it")
	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.a.id, "unknown")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound)
}

func TestIntegration_AClientIDIsTakenOncePerTenantAndAnApplicationUsesOnlyItsTenantsProfileAndGroup(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appA("shop")))

	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a.id, w.appA("shop")), port.ErrAlreadyExists, "twice in one tenant")
	assert.NoError(t, w.s.CreateApplication(ctx, w.b.id, w.appB("shop")), "but another tenant can use the same ID")
	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a.id, w.appOf(w.a, w.profB, w.groupA, "cross-profile")), port.ErrProfileNotFound,
		"the profile of another tenant is no profile of this one")
	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a.id, w.appOf(w.a, w.profA, w.groupB, "cross-group")), port.ErrGroupNotFound)
	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a.id, w.appOf(w.a, uuid.New(), w.groupA, "ghost")), port.ErrProfileNotFound)
	_, _, _, err := w.s.GetApplicationByClientID(ctx, w.a.id, "cross-profile")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound, "a refused application is not stored")

	dynamic := w.appA("dyn")
	dynamic.IsDynamic, dynamic.CreatedAt, dynamic.UpdatedAt, dynamic.LastUsedAt = true, time.Now(), time.Now(), time.Now()
	require.NoError(t, w.s.RegisterApplication(ctx, dynamic))
	dynamic.ID = uuid.New()
	assert.ErrorIs(t, w.s.RegisterApplication(ctx, dynamic), port.ErrAlreadyExists, "a registered client takes the same rule")
}

func TestIntegration_AnApplicationIsUpdatedOnlyInItsOwnTenantAndOnlyToItsOwnProfileAndGroup(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appA("shop")))
	require.NoError(t, w.s.CreateApplication(ctx, w.b.id, w.appB("shop")))
	other := testProfileRow(w.a.id, "other-profile", false)
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.a.id, other))

	change := w.appA("shop")
	change.ApplicationName, change.IsEnabled, change.ProfileID = "Renamed", false, other.ID
	require.NoError(t, w.s.UpdateApplication(ctx, w.a.id, "shop", change))

	got, profile, _, err := w.s.GetApplicationByClientID(ctx, w.a.id, "shop")
	require.NoError(t, err)
	assert.Equal(t, "Renamed", got.ApplicationName)
	assert.False(t, got.IsEnabled)
	assert.Equal(t, "other-profile", profile.ProfileName, "it points at the new profile")
	untouched, _, _, err := w.s.GetApplicationByClientID(ctx, w.b.id, "shop")
	require.NoError(t, err)
	assert.Equal(t, "App shop", untouched.ApplicationName, "the application of the same ID in another tenant is not touched")

	assert.ErrorIs(t, w.s.UpdateApplication(ctx, w.a.id, "unknown", change), port.ErrApplicationNotFound)
	bad := change
	bad.ProfileID = w.profB
	assert.ErrorIs(t, w.s.UpdateApplication(ctx, w.a.id, "shop", bad), port.ErrProfileNotFound, "not to the profile of another tenant")
	bad = change
	bad.GroupID = w.groupB
	assert.ErrorIs(t, w.s.UpdateApplication(ctx, w.a.id, "shop", bad), port.ErrGroupNotFound)
}

// Rotating the secret of a client is an update of the application: the hash that is saved replaces the stored one, and an
// update that passes back the hash it read leaves the secret as it was.
func TestIntegration_AnUpdateReplacesTheSecretHashAndKeepsItWhenPassedBack(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	old, rotated := "hash-old", "hash-new"
	app := w.appA("shop")
	app.ClientSecretHash = &old
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, app))
	other := w.appB("shop")
	other.ClientSecretHash = &old
	require.NoError(t, w.s.CreateApplication(ctx, w.b.id, other))

	got, _, _, err := w.s.GetApplicationByClientID(ctx, w.a.id, "shop")
	require.NoError(t, err)
	require.NoError(t, w.s.UpdateApplication(ctx, w.a.id, "shop", *got), "the hash that was read is passed back")
	got, _, _, _ = w.s.GetApplicationByClientID(ctx, w.a.id, "shop")
	require.NotNil(t, got.ClientSecretHash)
	assert.Equal(t, old, *got.ClientSecretHash)

	got.ClientSecretHash = &rotated
	require.NoError(t, w.s.UpdateApplication(ctx, w.a.id, "shop", *got))
	got, _, _, _ = w.s.GetApplicationByClientID(ctx, w.a.id, "shop")
	require.NotNil(t, got.ClientSecretHash)
	assert.Equal(t, rotated, *got.ClientSecretHash)
	untouched, _, _, _ := w.s.GetApplicationByClientID(ctx, w.b.id, "shop")
	assert.Equal(t, old, *untouched.ClientSecretHash, "the same client ID in another tenant keeps its secret")
}

func TestIntegration_ADeletedApplicationIsGoneOnlyFromItsTenantAndDeletingAnUnknownOneSaysSo(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appA("shop")))
	require.NoError(t, w.s.CreateApplication(ctx, w.b.id, w.appB("shop")))

	assert.ErrorIs(t, w.s.DeleteApplication(ctx, w.a.id, "unknown"), port.ErrApplicationNotFound)
	require.NoError(t, w.s.DeleteApplication(ctx, w.a.id, "shop"))

	_, _, _, err := w.s.GetApplicationByClientID(ctx, w.a.id, "shop")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound)
	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.b.id, "shop")
	assert.NoError(t, err, "the application of the same ID in another tenant stays")
	assert.ErrorIs(t, w.s.DeleteApplication(ctx, w.a.id, "shop"), port.ErrApplicationNotFound, "deleting twice says so")
}

func TestIntegration_AProfileKeepsItsSettingsAndItsNameIsTakenOncePerTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	custom := testProfileRow(w.a.id, "custom", false)
	custom.EnforceRTR, custom.RequirePKCE = true, true
	custom.GrantTypes = []model.GrantType{model.GrantTypeAuthorizationCode, model.GrantTypeRefreshToken}
	custom.AccessTokenLifetime, custom.RefreshTokenLifetime, custom.IDTokenLifetime = 5*time.Minute, 48*time.Hour, 2*time.Minute
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.a.id, custom))

	got, err := w.s.GetApplicationProfileByID(ctx, w.a.id, custom.ID)
	require.NoError(t, err)
	assert.Equal(t, custom.GrantTypes, got.GrantTypes)
	assert.Equal(t, []time.Duration{5 * time.Minute, 48 * time.Hour, 2 * time.Minute},
		[]time.Duration{got.AccessTokenLifetime, got.RefreshTokenLifetime, got.IDTokenLifetime})
	assert.True(t, got.EnforceRTR)
	byName, err := w.s.GetProfileByName(ctx, w.a.id, "custom")
	require.NoError(t, err)
	assert.Equal(t, custom.ID, byName.ID)

	_, err = w.s.GetApplicationProfileByID(ctx, w.b.id, custom.ID)
	assert.ErrorIs(t, err, port.ErrProfileNotFound, "another tenant does not see it")
	_, err = w.s.GetProfileByName(ctx, w.b.id, "custom")
	assert.ErrorIs(t, err, port.ErrProfileNotFound)
	assert.ErrorIs(t, w.s.CreateApplicationProfile(ctx, w.a.id, testProfileRow(w.a.id, "custom", false)), port.ErrAlreadyExists)
	assert.NoError(t, w.s.CreateApplicationProfile(ctx, w.b.id, testProfileRow(w.b.id, "custom", false)), "the same name in another tenant")

	renamed := *got
	renamed.ProfileName, renamed.AccessTokenLifetime, renamed.IsSystem = "renamed", 10*time.Minute, true
	require.NoError(t, w.s.UpdateApplicationProfile(ctx, w.a.id, renamed))
	after, err := w.s.GetApplicationProfileByID(ctx, w.a.id, custom.ID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", after.ProfileName)
	assert.Equal(t, 10*time.Minute, after.AccessTokenLifetime)
	assert.False(t, after.IsSystem, "an update cannot make a profile a system one")
	_, err = w.s.GetProfileByName(ctx, w.a.id, "custom")
	assert.ErrorIs(t, err, port.ErrProfileNotFound, "the old name no longer resolves")

	clash := *after
	clash.ProfileName = profileAName
	assert.ErrorIs(t, w.s.UpdateApplicationProfile(ctx, w.a.id, clash), port.ErrAlreadyExists, "a rename onto a taken name")
	ghost := testProfileRow(w.a.id, "ghost", false)
	assert.ErrorIs(t, w.s.UpdateApplicationProfile(ctx, w.a.id, ghost), port.ErrProfileNotFound)
	assert.ErrorIs(t, w.s.UpdateApplicationProfile(ctx, w.b.id, renamed), port.ErrProfileNotFound, "nor can another tenant change it")

	list, err := w.s.GetApplicationProfiles(ctx, w.a.id)
	require.NoError(t, err)
	names := make([]string, 0, len(list))
	for _, p := range list {
		names = append(names, p.ProfileName)
	}
	assert.Equal(t, []string{profileAName, "renamed"}, names, "the profiles of the tenant, by name")
}

func TestIntegration_AGroupKeepsItsWhitelistsAndItsNameIsTakenOncePerTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	group := testGroupRow(w.a.id, "custom", false, w.a.localIDP, w.a.ssoIDP)
	group.DefaultIDPID = &w.a.ssoIDP
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a.id, group))

	got, err := w.s.GetApplicationGroupByID(ctx, w.a.id, group.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []uuid.UUID{w.a.localIDP, w.a.ssoIDP}, got.AllowedIDPIDs)
	assert.Equal(t, &w.a.ssoIDP, got.DefaultIDPID)
	assert.Equal(t, group.RedirectURIs, got.RedirectURIs)
	byName, err := w.s.GetGroupByName(ctx, w.a.id, "custom")
	require.NoError(t, err)
	assert.Equal(t, group.ID, byName.ID)
	_, err = w.s.GetApplicationGroupByID(ctx, w.b.id, group.ID)
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "another tenant does not see it")
	assert.ErrorIs(t, w.s.CreateApplicationGroup(ctx, w.a.id, testGroupRow(w.a.id, "custom", false, w.a.localIDP)), port.ErrAlreadyExists)
	assert.NoError(t, w.s.CreateApplicationGroup(ctx, w.b.id, testGroupRow(w.b.id, "custom", false, w.b.localIDP)), "the same name in another tenant")

	update := *got
	update.GroupName, update.AllowedIDPIDs, update.DefaultIDPID, update.IsSystem = "renamed", []uuid.UUID{w.a.localIDP}, nil, true
	update.FrontChannelLogoutURI = "https://a.example.com/new-front"
	require.NoError(t, w.s.UpdateApplicationGroup(ctx, w.a.id, update))
	after, err := w.s.GetApplicationGroupByID(ctx, w.a.id, group.ID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", after.GroupName)
	assert.Equal(t, []uuid.UUID{w.a.localIDP}, after.AllowedIDPIDs, "the whitelist is replaced, not added to")
	assert.Nil(t, after.DefaultIDPID)
	assert.Equal(t, "https://a.example.com/new-front", after.FrontChannelLogoutURI)
	assert.False(t, after.IsSystem, "an update cannot make a group a system one")

	clash := update
	clash.GroupName = groupAName
	assert.ErrorIs(t, w.s.UpdateApplicationGroup(ctx, w.a.id, clash), port.ErrAlreadyExists)
	ghost := testGroupRow(w.a.id, "ghost", false, w.a.localIDP)
	assert.ErrorIs(t, w.s.UpdateApplicationGroup(ctx, w.a.id, ghost), port.ErrGroupNotFound, "an unknown group is not found, and no bindings are written for it")
	assert.ErrorIs(t, w.s.UpdateApplicationGroup(ctx, w.b.id, update), port.ErrGroupNotFound, "nor can another tenant change it")
	again, err := w.s.GetApplicationGroupByID(ctx, w.a.id, group.ID)
	require.NoError(t, err)
	assert.Equal(t, []uuid.UUID{w.a.localIDP}, again.AllowedIDPIDs, "the refused updates changed nothing")

	list, err := w.s.GetApplicationGroups(ctx, w.a.id)
	require.NoError(t, err)
	names := make([]string, 0, len(list))
	for _, g := range list {
		names = append(names, g.GroupName)
	}
	assert.Equal(t, []string{groupAName, "renamed"}, names, "the groups of the tenant, by name")
}

func names(apps []model.ApplicationSummary) []string {
	out := make([]string, 0, len(apps))
	for _, a := range apps {
		out = append(out, a.ApplicationName)
	}
	return out
}

func TestIntegration_TheSummariesListOnlyTheTenantsApplicationsStaticOnesByNameAndDynamicOnesByLastUse(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	register := func(clientID, name string, dynamic bool, lastUsed time.Time) {
		app := w.appA(clientID)
		app.ApplicationName, app.IsDynamic, app.CreatedAt, app.UpdatedAt, app.LastUsedAt = name, dynamic, now, now, lastUsed
		require.NoError(t, w.s.RegisterApplication(ctx, app))
	}
	register("s-zeta", "zeta", false, now)
	register("s-alpha", "alpha", false, now)
	register("d-old", "old", true, now.Add(-time.Hour))
	register("d-new", "new", true, now)
	require.NoError(t, w.s.RegisterApplication(ctx, func() model.Application {
		app := w.appB("other-tenant")
		app.IsDynamic, app.CreatedAt, app.UpdatedAt, app.LastUsedAt = true, now, now, now
		return app
	}()))

	static, err := w.s.GetStaticApplicationsSummary(ctx, w.a.id)
	require.NoError(t, err)
	assert.Equal(t, []string{"alpha", "zeta"}, names(static), "by name")
	dynamic, err := w.s.GetDynamicApplicationsSummary(ctx, w.a.id)
	require.NoError(t, err)
	assert.Equal(t, []string{"new", "old"}, names(dynamic), "the most recently used first")
	assert.Equal(t, groupAName, dynamic[0].GroupName, "with the names of its group and profile")
	assert.Equal(t, profileAName, dynamic[0].ProfileName)
	assert.True(t, dynamic[0].IsDynamic)
	assert.False(t, static[0].IsDynamic)
	assert.Equal(t, now, dynamic[0].LastUsedAt.Truncate(time.Second))

	byGroup, err := w.s.GetApplicationsByGroup(ctx, w.a.id, w.groupA)
	require.NoError(t, err)
	assert.Equal(t, []string{"alpha", "new", "old", "zeta"}, names(byGroup), "every application of the group, by name, none of the other tenant")
	byProfile, err := w.s.GetApplicationsByProfile(ctx, w.a.id, w.profA)
	require.NoError(t, err)
	assert.Len(t, byProfile, 4)
	none, err := w.s.GetApplicationsByGroup(ctx, w.a.id, w.groupB)
	require.NoError(t, err)
	assert.Empty(t, none, "the group of another tenant has none of this tenant's applications")
}

func TestIntegration_DeletingAGroupWithItsApplicationsTakesOnlyThatGroupInThatTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	extra := testGroupRow(w.a.id, "extra", false, w.a.localIDP)
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a.id, extra))
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appOf(w.a, w.profA, extra.ID, "in-extra-1")))
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appOf(w.a, w.profA, extra.ID, "in-extra-2")))
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, w.appA("in-group-a")))
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.b.id, testGroupRow(w.b.id, "extra", false, w.b.localIDP)))

	require.NoError(t, w.s.DeleteApplicationGroupWithApplications(ctx, w.a.id, "extra"))

	_, err := w.s.GetGroupByName(ctx, w.a.id, "extra")
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "the group is gone")
	for _, clientID := range []string{"in-extra-1", "in-extra-2"} {
		_, _, _, err := w.s.GetApplicationByClientID(ctx, w.a.id, clientID)
		assert.ErrorIs(t, err, port.ErrApplicationNotFound, "and so is %s", clientID)
	}
	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.a.id, "in-group-a")
	assert.NoError(t, err, "an application of another group stays")
	_, err = w.s.GetGroupByName(ctx, w.b.id, "extra")
	assert.NoError(t, err, "and so does the group of the same name in another tenant")
	assert.NoError(t, w.s.DeleteApplicationGroupWithApplications(ctx, w.a.id, "no-such-group"), "an unknown group is not an error")
}

// =============================================================================
// require_pkce survives every path a profile takes through the database
// =============================================================================

// Five hand-written statements read or write a profile, so each is checked for the column: a missed one would silently
// return false, which is the unsafe value.
func TestIntegration_RequirePKCEIsStoredAndReadBackOnEveryPath(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "pkce.example.com", false)
	profile := testProfileRow(tn.id, "spa", false)
	profile.RequirePKCE = true
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))

	byID, err := s.GetApplicationProfileByID(ctx, tn.id, profile.ID)
	require.NoError(t, err)
	byName, err := s.GetProfileByName(ctx, tn.id, "spa")
	require.NoError(t, err)
	list, err := s.GetApplicationProfiles(ctx, tn.id)
	require.NoError(t, err)

	assert.True(t, byID.RequirePKCE, "GetApplicationProfileByID")
	assert.True(t, byName.RequirePKCE, "GetProfileByName")
	require.Len(t, list, 1)
	assert.True(t, list[0].RequirePKCE, "GetApplicationProfiles")
}

func TestIntegration_RequirePKCECanBeSwitchedOffAndOnByAnUpdate(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "pkce-update.example.com", false)
	profile := testProfileRow(tn.id, "web", false)
	profile.RequirePKCE = true
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))

	profile.RequirePKCE = false
	require.NoError(t, s.UpdateApplicationProfile(ctx, tn.id, profile))
	off, err := s.GetApplicationProfileByID(ctx, tn.id, profile.ID)
	require.NoError(t, err)

	profile.RequirePKCE = true
	require.NoError(t, s.UpdateApplicationProfile(ctx, tn.id, profile))
	on, err := s.GetApplicationProfileByID(ctx, tn.id, profile.ID)
	require.NoError(t, err)

	assert.False(t, off.RequirePKCE)
	assert.True(t, on.RequirePKCE)
}

// The application path (what the token and authorize endpoints read) carries it too: it is the one that decides.
func TestIntegration_RequirePKCEReachesTheEndpointsThroughTheClientLookup(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "pkce-client.example.com", false)
	profile := testProfileRow(tn.id, "public-spa", false)
	profile.TokenEndpointAuthMethod = model.AuthMethodNone
	profile.RequirePKCE = true
	group := testGroupRow(tn.id, "g", false, tn.localIDP)
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))
	require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, group))
	require.NoError(t, s.CreateApplication(ctx, tn.id, model.Application{
		ID: profile.ID, TenantID: tn.id, ProfileID: profile.ID, GroupID: group.ID, ClientID: "spa-client", ApplicationName: "SPA", IsEnabled: true,
	}))

	_, got, _, err := s.GetApplicationByClientID(ctx, tn.id, "spa-client")

	require.NoError(t, err)
	assert.True(t, got.RequirePKCE)
	assert.True(t, got.PKCERequired())
}
