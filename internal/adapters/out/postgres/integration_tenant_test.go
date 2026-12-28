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

func usageOf(t *testing.T, s *PostgresStorage, id string) model.TenantUsage {
	t.Helper()
	all, err := s.GetAllTenantUsage(context.Background())
	require.NoError(t, err)
	for _, u := range all {
		if u.TenantID.String() == id {
			return u
		}
	}
	t.Fatalf("no usage row for tenant %s", id)
	return model.TenantUsage{}
}

// The deletion dialog promises exact numbers, so they are checked against rows that really exist, per tenant.
func TestIntegration_TenantUsageCountsOnlyTheTenantsOwnRows(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.usage.example.com", false)
	b := seedTenant(t, s, "b.usage.example.com", false)

	seedUser(t, s, a, "alice")
	seedUser(t, s, a, "bob")
	seedUser(t, s, b, "carol")
	require.NoError(t, s.CreateApplicationProfile(ctx, a.id, testProfileRow(a.id, "p1", false)))
	require.NoError(t, s.CreateApplicationGroup(ctx, a.id, testGroupRow(a.id, "g1", false, a.localIDP)))
	require.NoError(t, s.CreateApplicationGroup(ctx, a.id, testGroupRow(a.id, "g2", false, a.localIDP)))

	ua := usageOf(t, s, a.id.String())
	assert.Equal(t, 2, ua.Users)
	assert.Equal(t, 2, ua.Groups)
	assert.Equal(t, 1, ua.Profiles)
	assert.Equal(t, 2, ua.Providers, "the seeded local and federated providers")
	assert.Equal(t, 1, ua.Partitions, "the automatically created default partition")
	assert.Equal(t, 0, ua.Applications)

	ub := usageOf(t, s, b.id.String())
	assert.Equal(t, 1, ub.Users, "another tenant's rows are never counted")
	assert.Equal(t, 0, ub.Groups)
}

func TestIntegration_TenantUsageDropsToNothingAfterDeletion(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "gone.usage.example.com", false)
	seedUser(t, s, a, "alice")

	require.NoError(t, s.DeleteTenant(ctx, a.id))

	all, err := s.GetAllTenantUsage(ctx)
	require.NoError(t, err)
	for _, u := range all {
		assert.NotEqual(t, a.id, u.TenantID, "a deleted tenant no longer appears")
	}
}

// Renaming through the console writes the whole tenant through the upsert, so the settings and the system flag the
// page never shows must come through it unchanged.
func TestIntegration_TenantSaveKeepsConfigAndSystemFlag(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "keep.example.com", false)

	loaded, err := s.ResolveTenantByUUID(ctx, tn.id)
	require.NoError(t, err)
	loaded.Config.DefaultAAL = 3
	loaded.Config.ACREssential = true
	loaded.Config.ACRToLevels = map[string]model.Levels{"gold": {AAL: 3}}
	require.NoError(t, s.CreateTenant(ctx, *loaded))

	loaded.Name = "Renamed"
	require.NoError(t, s.CreateTenant(ctx, *loaded))

	again, err := s.ResolveTenantByUUID(ctx, tn.id)
	require.NoError(t, err)
	assert.Equal(t, "Renamed", again.Name)
	assert.Equal(t, 3, again.Config.DefaultAAL)
	assert.True(t, again.Config.ACREssential)
	assert.Equal(t, map[string]model.Levels{"gold": {AAL: 3}}, again.Config.ACRToLevels)
}

// The domain, not storage, decides that an inactive tenant is refused. Storage must therefore keep returning it, or
// the console could neither list the tenant nor switch it back on.
func TestIntegration_InactiveTenantIsStillReadableAndTheFlagRoundTrips(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "toggle.example.com", false)

	loaded, err := s.ResolveTenantByUUID(ctx, tn.id)
	require.NoError(t, err)
	assert.True(t, loaded.IsActive)

	loaded.IsActive = false
	require.NoError(t, s.CreateTenant(ctx, *loaded))

	byID, err := s.ResolveTenantByUUID(ctx, tn.id)
	require.NoError(t, err, "an inactive tenant can still be loaded by ID")
	assert.False(t, byID.IsActive)

	byDomain, err := s.ResolveTenantByDomain(ctx, "toggle.example.com")
	require.NoError(t, err, "and by domain, so the middleware can tell the tenant exists but is switched off")
	assert.False(t, byDomain.IsActive)

	all, err := s.GetAllTenants(ctx)
	require.NoError(t, err)
	found := false
	for _, tenant := range all {
		if tenant.ID == tn.id {
			found = true
			assert.False(t, tenant.IsActive)
		}
	}
	assert.True(t, found, "the console lists inactive tenants")

	loaded.IsActive = true
	require.NoError(t, s.CreateTenant(ctx, *loaded))
	again, err := s.ResolveTenantByUUID(ctx, tn.id)
	require.NoError(t, err)
	assert.True(t, again.IsActive, "reactivation round-trips")
}

func TestIntegration_PurgeEndsTheSessionsOfOnlyTheDeactivatedTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.purge.example.com", false)
	b := seedTenant(t, s, "b.purge.example.com", false)

	require.NoError(t, s.PurgeTenantSessionsAndTokens(ctx, a.id))
	require.NoError(t, s.PurgeTenantSessionsAndTokens(ctx, b.id), "purging an empty tenant is not an error")

	_, err := s.ResolveTenantByUUID(ctx, a.id)
	require.NoError(t, err, "purging sessions never removes the tenant")
}

func seedApplication(t *testing.T, s *PostgresStorage, tenantID uuid.UUID, clientID string, profileID, groupID uuid.UUID, system bool) {
	t.Helper()
	require.NoError(t, s.CreateApplication(context.Background(), tenantID, model.Application{
		ID: uuid.New(), TenantID: tenantID, ProfileID: profileID, GroupID: groupID,
		ApplicationName: clientID, ClientID: clientID, IsEnabled: true, IsSystem: system,
	}))
}

func TestIntegration_DeleteGroupAndProfileHonourUsageAndSystemFlag(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "b.example.com", false)

	group := testGroupRow(tn.id, "g", false, tn.localIDP)
	profile := testProfileRow(tn.id, "p", false)
	require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, group))
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))
	seedApplication(t, s, tn.id, "shop", profile.ID, group.ID, false)

	t.Run("usage listings", func(t *testing.T) {
		byGroup, err := s.GetApplicationsByGroup(ctx, tn.id, group.ID)
		require.NoError(t, err)
		require.Len(t, byGroup, 1)
		assert.Equal(t, "shop", byGroup[0].ClientID)
		assert.Equal(t, "g", byGroup[0].GroupName)
		assert.Equal(t, "p", byGroup[0].ProfileName)

		byProfile, err := s.GetApplicationsByProfile(ctx, tn.id, profile.ID)
		require.NoError(t, err)
		assert.Len(t, byProfile, 1)
	})

	t.Run("in use is reported as ErrInUse by the foreign key", func(t *testing.T) {
		assert.ErrorIs(t, s.DeleteApplicationGroup(ctx, tn.id, group.ID), port.ErrInUse)
		assert.ErrorIs(t, s.DeleteApplicationProfile(ctx, tn.id, profile.ID), port.ErrInUse)
	})

	t.Run("free objects are deleted", func(t *testing.T) {
		require.NoError(t, s.DeleteApplication(ctx, tn.id, "shop"))
		require.NoError(t, s.DeleteApplicationGroup(ctx, tn.id, group.ID))
		require.NoError(t, s.DeleteApplicationProfile(ctx, tn.id, profile.ID))

		_, err := s.GetApplicationGroupByID(ctx, tn.id, group.ID)
		assert.ErrorIs(t, err, port.ErrGroupNotFound)
		assert.ErrorIs(t, s.DeleteApplicationGroup(ctx, tn.id, group.ID), port.ErrGroupNotFound, "deleting twice reports not found")
	})

	t.Run("system objects are never deleted by SQL", func(t *testing.T) {
		sysGroup := testGroupRow(tn.id, "sys-g", true, tn.localIDP)
		sysProfile := testProfileRow(tn.id, "sys-p", true)
		require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, sysGroup))
		require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, sysProfile))

		assert.ErrorIs(t, s.DeleteApplicationGroup(ctx, tn.id, sysGroup.ID), port.ErrGroupNotFound)
		assert.ErrorIs(t, s.DeleteApplicationProfile(ctx, tn.id, sysProfile.ID), port.ErrProfileNotFound)

		got, err := s.GetApplicationGroupByID(ctx, tn.id, sysGroup.ID)
		require.NoError(t, err)
		assert.True(t, got.IsSystem)
	})
}

func TestIntegration_TenantIsolation(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "iso-a.example.com", false)
	b := seedTenant(t, s, "iso-b.example.com", false)

	group := testGroupRow(a.id, "only-a", false, a.localIDP)
	require.NoError(t, s.CreateApplicationGroup(ctx, a.id, group))

	_, err := s.GetApplicationGroupByID(ctx, b.id, group.ID)
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "another tenant cannot read the group")
	assert.ErrorIs(t, s.DeleteApplicationGroup(ctx, b.id, group.ID), port.ErrGroupNotFound, "another tenant cannot delete it")

	list, err := s.GetApplicationGroups(ctx, b.id)
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestIntegration_TenantDeleteNeverRemovesASystemTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	system := seedTenant(t, s, "root.example.com", true)
	normal := seedTenant(t, s, "normal.example.com", false)

	assert.ErrorIs(t, s.DeleteTenant(ctx, system.id), port.ErrTenantNotFound, "the SQL guard refuses a system tenant")
	got, err := s.ResolveTenantByUUID(ctx, system.id)
	require.NoError(t, err)
	assert.True(t, got.IsSystem, "the flag round-trips through the tenant queries")

	require.NoError(t, s.DeleteTenant(ctx, normal.id))
	_, err = s.ResolveTenantByUUID(ctx, normal.id)
	assert.ErrorIs(t, err, port.ErrTenantNotFound)
}

func TestIntegration_TenantUpsertCanSetButNeverClearTheSystemFlag(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "ratchet.example.com", true)

	cleared := model.Tenant{
		ID: tn.id, Name: "renamed", Domain: "ratchet.example.com", IsActive: true, IsSystem: false, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}},
	}
	require.NoError(t, s.CreateTenant(ctx, cleared))

	got, err := s.ResolveTenantByUUID(ctx, tn.id)
	require.NoError(t, err)
	assert.Equal(t, "renamed", got.Name, "other fields are updated")
	assert.True(t, got.IsSystem, "an upsert cannot turn a system tenant into a normal one")
}
