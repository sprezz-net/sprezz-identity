package memory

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

// The memory adapter stands in for Postgres in the service tests, so the applications, groups and profiles of a tenant
// have to follow the same rules here: names and client IDs taken once per tenant, nothing crossing from one tenant to
// another, unknown objects reported as such. integration_application_test.go asks the same of Postgres.

type appWorld struct {
	s             *Storage
	a, b          uuid.UUID
	groupA, profA uuid.UUID
	groupB, profB uuid.UUID
	idpA, idpA2   uuid.UUID
}

const (
	groupAName   = "group-a"
	profileAName = "profile-a"
)

func groupRow(tenant uuid.UUID, name string, system bool, idps ...uuid.UUID) model.ApplicationGroup {
	return model.ApplicationGroup{
		ID: uuid.New(), TenantID: tenant, GroupName: name, IsEnabled: true, IsSystem: system,
		RedirectURI: "https://a.example.com/cb", RedirectURIs: []string{"https://a.example.com/cb"},
		AllowedScopes: []string{"openid"}, AllowedIDPIDs: idps,
	}
}

func profileRow(tenant uuid.UUID, name string, system bool) model.ApplicationProfile {
	return model.ApplicationProfile{
		ID: uuid.New(), TenantID: tenant, ProfileName: name, IsEnabled: true, IsSystem: system,
		GrantTypes:          []model.GrantType{model.GrantTypeAuthorizationCode},
		AccessTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour, IDTokenLifetime: 15 * time.Minute,
	}
}

func newAppWorld(t *testing.T) appWorld {
	t.Helper()
	ctx := context.Background()
	w := appWorld{s: NewStorage("production"), a: uuid.New(), b: uuid.New(), idpA: uuid.New(), idpA2: uuid.New()}
	ga, pa := groupRow(w.a, groupAName, false, w.idpA), profileRow(w.a, profileAName, false)
	gb, pb := groupRow(w.b, "group-b", false, uuid.New()), profileRow(w.b, "profile-b", false)
	for _, err := range []error{
		w.s.CreateApplicationGroup(ctx, w.a, ga), w.s.CreateApplicationProfile(ctx, w.a, pa),
		w.s.CreateApplicationGroup(ctx, w.b, gb), w.s.CreateApplicationProfile(ctx, w.b, pb),
	} {
		require.NoError(t, err)
	}
	w.groupA, w.profA, w.groupB, w.profB = ga.ID, pa.ID, gb.ID, pb.ID
	return w
}

func (w appWorld) appOf(tenant, profile, group uuid.UUID, clientID string) model.Application {
	return model.Application{ID: uuid.New(), TenantID: tenant, ProfileID: profile, GroupID: group, ApplicationName: "App " + clientID, ClientID: clientID, IsEnabled: true}
}

func (w appWorld) appA(clientID string) model.Application {
	return w.appOf(w.a, w.profA, w.groupA, clientID)
}
func (w appWorld) appB(clientID string) model.Application {
	return w.appOf(w.b, w.profB, w.groupB, clientID)
}

func TestApplication_AnApplicationIsStoredWithItsProfileAndGroupAndBelongsToItsTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	app := w.appA("shop")
	app.IsEnabled = false
	secret := "hash"
	app.ClientSecretHash = &secret
	require.NoError(t, w.s.CreateApplication(ctx, w.a, app))

	got, profile, group, err := w.s.GetApplicationByClientID(ctx, w.a, "shop")

	require.NoError(t, err)
	assert.Equal(t, app.ID, got.ID)
	assert.False(t, got.IsEnabled, "a disabled application is stored disabled")
	assert.Equal(t, &secret, got.ClientSecretHash)
	assert.Equal(t, profileAName, profile.ProfileName, "with the profile it points at")
	assert.Equal(t, groupAName, group.GroupName, "and its group")

	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("live")))
	live, _, _, err := w.s.GetApplicationByClientID(ctx, w.a, "live")
	require.NoError(t, err)
	assert.True(t, live.IsEnabled, "and an enabled one is stored enabled")

	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.b, "shop")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound, "another tenant does not see it")
	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.a, "unknown")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound)
}

func TestApplication_AClientIDIsTakenOncePerTenantAndAnApplicationUsesOnlyItsTenantsProfileAndGroup(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("shop")))

	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a, w.appA("shop")), port.ErrAlreadyExists, "twice in one tenant")
	assert.NoError(t, w.s.CreateApplication(ctx, w.b, w.appB("shop")), "but another tenant can use the same ID")
	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a, w.appOf(w.a, w.profB, w.groupA, "cross-profile")), port.ErrProfileNotFound,
		"the profile of another tenant is no profile of this one")
	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a, w.appOf(w.a, w.profA, w.groupB, "cross-group")), port.ErrGroupNotFound)
	assert.ErrorIs(t, w.s.CreateApplication(ctx, w.a, w.appOf(w.a, uuid.New(), w.groupA, "ghost")), port.ErrProfileNotFound)
	_, _, _, err := w.s.GetApplicationByClientID(ctx, w.a, "cross-profile")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound, "a refused application is not stored")

	dynamic := w.appA("dyn")
	dynamic.IsDynamic = true
	require.NoError(t, w.s.RegisterApplication(ctx, dynamic))
	dynamic.ID = uuid.New()
	assert.ErrorIs(t, w.s.RegisterApplication(ctx, dynamic), port.ErrAlreadyExists, "a registered client takes the same rule")
}

func TestApplication_AnApplicationIsUpdatedOnlyInItsOwnTenantAndOnlyToItsOwnProfileAndGroup(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("shop")))
	require.NoError(t, w.s.CreateApplication(ctx, w.b, w.appB("shop")))
	other := profileRow(w.a, "other-profile", false)
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.a, other))

	change := w.appA("shop")
	change.ApplicationName, change.IsEnabled, change.ProfileID = "Renamed", false, other.ID
	require.NoError(t, w.s.UpdateApplication(ctx, w.a, "shop", change))

	got, profile, _, err := w.s.GetApplicationByClientID(ctx, w.a, "shop")
	require.NoError(t, err)
	assert.Equal(t, "Renamed", got.ApplicationName)
	assert.False(t, got.IsEnabled)
	assert.Equal(t, "other-profile", profile.ProfileName, "it points at the new profile")
	untouched, _, _, err := w.s.GetApplicationByClientID(ctx, w.b, "shop")
	require.NoError(t, err)
	assert.Equal(t, "App shop", untouched.ApplicationName, "the application of the same ID in another tenant is not touched")

	assert.ErrorIs(t, w.s.UpdateApplication(ctx, w.a, "unknown", change), port.ErrApplicationNotFound)
	bad := change
	bad.ProfileID = w.profB
	assert.ErrorIs(t, w.s.UpdateApplication(ctx, w.a, "shop", bad), port.ErrProfileNotFound, "not to the profile of another tenant")
	bad = change
	bad.GroupID = w.groupB
	assert.ErrorIs(t, w.s.UpdateApplication(ctx, w.a, "shop", bad), port.ErrGroupNotFound)
}

// Rotating the secret of a client is an update of the application: the hash that is saved replaces the stored one, and an
// update that passes back the hash it read leaves the secret as it was.
func TestApplication_AnUpdateReplacesTheSecretHashAndKeepsItWhenPassedBack(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	old, rotated := "hash-old", "hash-new"
	app := w.appA("shop")
	app.ClientSecretHash = &old
	require.NoError(t, w.s.CreateApplication(ctx, w.a, app))
	other := w.appB("shop")
	other.ClientSecretHash = &old
	require.NoError(t, w.s.CreateApplication(ctx, w.b, other))

	got, _, _, err := w.s.GetApplicationByClientID(ctx, w.a, "shop")
	require.NoError(t, err)
	require.NoError(t, w.s.UpdateApplication(ctx, w.a, "shop", *got), "the hash that was read is passed back")
	got, _, _, _ = w.s.GetApplicationByClientID(ctx, w.a, "shop")
	require.NotNil(t, got.ClientSecretHash)
	assert.Equal(t, old, *got.ClientSecretHash)

	got.ClientSecretHash = &rotated
	require.NoError(t, w.s.UpdateApplication(ctx, w.a, "shop", *got))
	got, _, _, _ = w.s.GetApplicationByClientID(ctx, w.a, "shop")
	require.NotNil(t, got.ClientSecretHash)
	assert.Equal(t, rotated, *got.ClientSecretHash)
	untouched, _, _, _ := w.s.GetApplicationByClientID(ctx, w.b, "shop")
	assert.Equal(t, old, *untouched.ClientSecretHash, "the same client ID in another tenant keeps its secret")
}

func TestApplication_ADeletedApplicationIsGoneOnlyFromItsTenantAndDeletingAnUnknownOneSaysSo(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("shop")))
	require.NoError(t, w.s.CreateApplication(ctx, w.b, w.appB("shop")))

	assert.ErrorIs(t, w.s.DeleteApplication(ctx, w.a, "unknown"), port.ErrApplicationNotFound)
	assert.ErrorIs(t, w.s.DeleteApplication(ctx, w.b, "other-clients-id"), port.ErrApplicationNotFound)
	require.NoError(t, w.s.DeleteApplication(ctx, w.a, "shop"))

	_, _, _, err := w.s.GetApplicationByClientID(ctx, w.a, "shop")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound)
	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.b, "shop")
	assert.NoError(t, err, "the application of the same ID in another tenant stays")
	assert.ErrorIs(t, w.s.DeleteApplication(ctx, w.a, "shop"), port.ErrApplicationNotFound, "deleting twice says so")
}

func TestApplication_AProfileKeepsItsSettingsAndItsNameIsTakenOncePerTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	custom := profileRow(w.a, "custom", false)
	custom.EnforceRTR = true
	custom.AccessTokenLifetime = 5 * time.Minute
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.a, custom))

	got, err := w.s.GetApplicationProfileByID(ctx, w.a, custom.ID)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Minute, got.AccessTokenLifetime)
	assert.True(t, got.EnforceRTR)
	byName, err := w.s.GetProfileByName(ctx, w.a, "custom")
	require.NoError(t, err)
	assert.Equal(t, custom.ID, byName.ID)

	_, err = w.s.GetApplicationProfileByID(ctx, w.b, custom.ID)
	assert.ErrorIs(t, err, port.ErrProfileNotFound, "another tenant does not see it")
	_, err = w.s.GetProfileByName(ctx, w.b, "custom")
	assert.ErrorIs(t, err, port.ErrProfileNotFound)
	assert.ErrorIs(t, w.s.CreateApplicationProfile(ctx, w.a, profileRow(w.a, "custom", false)), port.ErrAlreadyExists)
	assert.NoError(t, w.s.CreateApplicationProfile(ctx, w.b, profileRow(w.b, "custom", false)), "the same name in another tenant")
	assert.Error(t, w.s.CreateApplicationProfile(ctx, w.a, profileRow(w.b, "x", false)), "a profile of one tenant is not created in another")

	renamed := *got
	renamed.ProfileName, renamed.AccessTokenLifetime, renamed.IsSystem = "renamed", 10*time.Minute, true
	require.NoError(t, w.s.UpdateApplicationProfile(ctx, w.a, renamed))
	after, err := w.s.GetApplicationProfileByID(ctx, w.a, custom.ID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", after.ProfileName)
	assert.Equal(t, 10*time.Minute, after.AccessTokenLifetime)
	assert.False(t, after.IsSystem, "an update cannot make a profile a system one")
	assert.False(t, after.UpdatedAt.IsZero(), "and the change is dated")
	_, err = w.s.GetProfileByName(ctx, w.a, "custom")
	assert.ErrorIs(t, err, port.ErrProfileNotFound, "the old name no longer resolves")

	clash := *after
	clash.ProfileName = profileAName
	assert.ErrorIs(t, w.s.UpdateApplicationProfile(ctx, w.a, clash), port.ErrAlreadyExists, "a rename onto a taken name")
	assert.ErrorIs(t, w.s.UpdateApplicationProfile(ctx, w.a, profileRow(w.a, "ghost", false)), port.ErrProfileNotFound)
	assert.ErrorIs(t, w.s.UpdateApplicationProfile(ctx, w.b, renamed), port.ErrProfileNotFound, "nor can another tenant change it")
	same := *after
	same.AccessTokenLifetime = time.Minute
	assert.NoError(t, w.s.UpdateApplicationProfile(ctx, w.a, same), "saving a profile under its own name is no clash")

	list, err := w.s.GetApplicationProfiles(ctx, w.a)
	require.NoError(t, err)
	listed := make([]string, 0, len(list))
	for _, p := range list {
		listed = append(listed, p.ProfileName)
	}
	assert.Equal(t, []string{profileAName, "renamed"}, listed, "the profiles of the tenant, by name")
}

func TestApplication_AGroupKeepsItsWhitelistsAndItsNameIsTakenOncePerTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	group := groupRow(w.a, "custom", false, w.idpA, w.idpA2)
	group.DefaultIDPID = &w.idpA2
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a, group))

	got, err := w.s.GetApplicationGroupByID(ctx, w.a, group.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []uuid.UUID{w.idpA, w.idpA2}, got.AllowedIDPIDs)
	assert.Equal(t, &w.idpA2, got.DefaultIDPID)
	byName, err := w.s.GetGroupByName(ctx, w.a, "custom")
	require.NoError(t, err)
	assert.Equal(t, group.ID, byName.ID)
	_, err = w.s.GetApplicationGroupByID(ctx, w.b, group.ID)
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "another tenant does not see it")
	assert.ErrorIs(t, w.s.CreateApplicationGroup(ctx, w.a, groupRow(w.a, "custom", false)), port.ErrAlreadyExists)
	assert.NoError(t, w.s.CreateApplicationGroup(ctx, w.b, groupRow(w.b, "custom", false)), "the same name in another tenant")
	assert.Error(t, w.s.CreateApplicationGroup(ctx, w.a, groupRow(w.b, "x", false)), "a group of one tenant is not created in another")

	update := *got
	update.GroupName, update.AllowedIDPIDs, update.DefaultIDPID, update.IsSystem = "renamed", []uuid.UUID{w.idpA}, nil, true
	update.FrontChannelLogoutURI = "https://a.example.com/new-front"
	require.NoError(t, w.s.UpdateApplicationGroup(ctx, w.a, update))
	after, err := w.s.GetApplicationGroupByID(ctx, w.a, group.ID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", after.GroupName)
	assert.Equal(t, []uuid.UUID{w.idpA}, after.AllowedIDPIDs, "the whitelist is replaced, not added to")
	assert.Nil(t, after.DefaultIDPID)
	assert.Equal(t, "https://a.example.com/new-front", after.FrontChannelLogoutURI)
	assert.False(t, after.IsSystem, "an update cannot make a group a system one")
	assert.False(t, after.UpdatedAt.IsZero(), "and the change is dated")
	_, err = w.s.GetGroupByName(ctx, w.a, "custom")
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "the old name no longer resolves")

	clash := update
	clash.GroupName = groupAName
	assert.ErrorIs(t, w.s.UpdateApplicationGroup(ctx, w.a, clash), port.ErrAlreadyExists)
	assert.ErrorIs(t, w.s.UpdateApplicationGroup(ctx, w.a, groupRow(w.a, "ghost", false)), port.ErrGroupNotFound)
	assert.ErrorIs(t, w.s.UpdateApplicationGroup(ctx, w.b, update), port.ErrGroupNotFound, "nor can another tenant change it")
	again, err := w.s.GetApplicationGroupByID(ctx, w.a, group.ID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", again.GroupName, "the refused updates changed nothing")
	same := *again
	same.RedirectURI = "https://a.example.com/other"
	assert.NoError(t, w.s.UpdateApplicationGroup(ctx, w.a, same), "saving a group under its own name is no clash")

	list, err := w.s.GetApplicationGroups(ctx, w.a)
	require.NoError(t, err)
	listed := make([]string, 0, len(list))
	for _, g := range list {
		listed = append(listed, g.GroupName)
	}
	assert.Equal(t, []string{groupAName, "renamed"}, listed, "the groups of the tenant, by name")
}

func TestApplication_WhatIsReadIsACopyThatChangesNothingInTheStore(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("shop")))

	app, profile, group, err := w.s.GetApplicationByClientID(ctx, w.a, "shop")
	require.NoError(t, err)
	app.ApplicationName, profile.ProfileName, group.GroupName = "changed", "changed", "changed"
	listed, err := w.s.GetApplicationGroups(ctx, w.a)
	require.NoError(t, err)
	listed[0].GroupName = "changed"

	again, againProfile, againGroup, err := w.s.GetApplicationByClientID(ctx, w.a, "shop")
	require.NoError(t, err)
	assert.Equal(t, "App shop", again.ApplicationName)
	assert.Equal(t, profileAName, againProfile.ProfileName)
	assert.Equal(t, groupAName, againGroup.GroupName)
	stored, err := w.s.GetApplicationGroupByID(ctx, w.a, w.groupA)
	require.NoError(t, err)
	assert.Equal(t, groupAName, stored.GroupName, "a caller changing what it was given does not change the store")
}

func summaryNames(apps []model.ApplicationSummary) []string {
	out := make([]string, 0, len(apps))
	for _, a := range apps {
		out = append(out, a.ApplicationName)
	}
	return out
}

func TestApplication_TheSummariesListOnlyTheTenantsApplicationsStaticOnesByNameAndDynamicOnesByLastUse(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	register := func(app model.Application, name string, dynamic bool, lastUsed time.Time) {
		app.ApplicationName, app.IsDynamic, app.CreatedAt, app.UpdatedAt, app.LastUsedAt = name, dynamic, now, now, lastUsed
		require.NoError(t, w.s.RegisterApplication(ctx, app))
	}
	register(w.appA("s-zeta"), "zeta", false, now)
	register(w.appA("s-alpha"), "alpha", false, now)
	register(w.appA("d-old"), "old", true, now.Add(-time.Hour))
	register(w.appA("d-new"), "new", true, now)
	register(w.appB("other-tenant"), "elsewhere", true, now)

	static, err := w.s.GetStaticApplicationsSummary(ctx, w.a)
	require.NoError(t, err)
	assert.Equal(t, []string{"alpha", "zeta"}, summaryNames(static), "by name")
	dynamic, err := w.s.GetDynamicApplicationsSummary(ctx, w.a)
	require.NoError(t, err)
	assert.Equal(t, []string{"new", "old"}, summaryNames(dynamic), "the most recently used first")
	assert.Equal(t, groupAName, dynamic[0].GroupName, "with the names of its group and profile")
	assert.Equal(t, profileAName, dynamic[0].ProfileName)
	assert.True(t, dynamic[0].IsDynamic)
	assert.False(t, static[0].IsDynamic)

	byGroup, err := w.s.GetApplicationsByGroup(ctx, w.a, w.groupA)
	require.NoError(t, err)
	assert.Equal(t, []string{"alpha", "new", "old", "zeta"}, summaryNames(byGroup), "every application of the group, by name, none of the other tenant")
	byProfile, err := w.s.GetApplicationsByProfile(ctx, w.a, w.profA)
	require.NoError(t, err)
	assert.Len(t, byProfile, 4)
	none, err := w.s.GetApplicationsByGroup(ctx, w.a, w.groupB)
	require.NoError(t, err)
	assert.Empty(t, none, "the group of another tenant has none of this tenant's applications")
}

func TestApplication_AGroupOrProfileInUseOrOfTheSystemIsNotDeletedAndOneOfAnotherTenantIsNotFound(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("shop")))
	sysGroup, sysProfile := groupRow(w.a, "sys-g", true), profileRow(w.a, "sys-p", true)
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a, sysGroup))
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.a, sysProfile))
	free, freeProfile := groupRow(w.a, "free-g", false), profileRow(w.a, "free-p", false)
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a, free))
	require.NoError(t, w.s.CreateApplicationProfile(ctx, w.a, freeProfile))

	assert.ErrorIs(t, w.s.DeleteApplicationGroup(ctx, w.a, w.groupA), port.ErrInUse, "an application still uses the group")
	assert.ErrorIs(t, w.s.DeleteApplicationProfile(ctx, w.a, w.profA), port.ErrInUse, "and the profile")
	assert.ErrorIs(t, w.s.DeleteApplicationGroup(ctx, w.a, sysGroup.ID), port.ErrGroupNotFound, "a system group is never deleted")
	assert.ErrorIs(t, w.s.DeleteApplicationProfile(ctx, w.a, sysProfile.ID), port.ErrProfileNotFound)
	assert.ErrorIs(t, w.s.DeleteApplicationGroup(ctx, w.b, free.ID), port.ErrGroupNotFound, "another tenant cannot delete it")
	assert.ErrorIs(t, w.s.DeleteApplicationProfile(ctx, w.b, freeProfile.ID), port.ErrProfileNotFound)

	require.NoError(t, w.s.DeleteApplicationGroup(ctx, w.a, free.ID))
	require.NoError(t, w.s.DeleteApplicationProfile(ctx, w.a, freeProfile.ID))
	_, err := w.s.GetGroupByName(ctx, w.a, "free-g")
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "a free group is gone, and its name is free again")
	assert.NoError(t, w.s.CreateApplicationGroup(ctx, w.a, groupRow(w.a, "free-g", false)))
	assert.ErrorIs(t, w.s.DeleteApplicationGroup(ctx, w.a, free.ID), port.ErrGroupNotFound, "deleting twice says so")
	assert.ErrorIs(t, w.s.DeleteApplicationProfile(ctx, w.a, freeProfile.ID), port.ErrProfileNotFound)
}

func TestApplication_DeletingAGroupWithItsApplicationsTakesOnlyThatGroupInThatTenant(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	extra := groupRow(w.a, "extra", false)
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a, extra))
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appOf(w.a, w.profA, extra.ID, "in-extra-1")))
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appOf(w.a, w.profA, extra.ID, "in-extra-2")))
	require.NoError(t, w.s.CreateApplication(ctx, w.a, w.appA("in-group-a")))
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.b, groupRow(w.b, "extra", false)))

	require.NoError(t, w.s.DeleteApplicationGroupWithApplications(ctx, w.a, "extra"))

	_, err := w.s.GetGroupByName(ctx, w.a, "extra")
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "the group is gone")
	for _, clientID := range []string{"in-extra-1", "in-extra-2"} {
		_, _, _, err := w.s.GetApplicationByClientID(ctx, w.a, clientID)
		assert.ErrorIs(t, err, port.ErrApplicationNotFound, "and so is %s", clientID)
	}
	_, _, _, err = w.s.GetApplicationByClientID(ctx, w.a, "in-group-a")
	assert.NoError(t, err, "an application of another group stays")
	_, err = w.s.GetGroupByName(ctx, w.b, "extra")
	assert.NoError(t, err, "and so does the group of the same name in another tenant")
	assert.NoError(t, w.s.DeleteApplicationGroupWithApplications(ctx, w.a, "no-such-group"), "an unknown group is not an error")
}
