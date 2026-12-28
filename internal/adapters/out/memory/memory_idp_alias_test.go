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

// The memory adapter stands in for Postgres in the tests of the services, so a provider has to be stored, found, listed and
// refused here as it is there. integration_idp_test.go asks the same of Postgres.

func provider(tenantID uuid.UUID, alias, idpType string, partition int64) model.IdentityProvider {
	return model.IdentityProvider{ID: uuid.New(), TenantID: tenantID, Alias: alias, IDPType: idpType, PartitionID: partition, Enabled: true}
}

// idpWorld is two tenants, each with its default partition and a second one, so that nothing can cross over unseen.
type idpWorld struct {
	s                               *Storage
	a, b                            uuid.UUID
	partA, partA2, partB, partBOnly int64
}

func newIdpWorld(t *testing.T) idpWorld {
	t.Helper()
	ctx := context.Background()
	w := idpWorld{s: NewStorage("production"), a: uuid.New(), b: uuid.New()}
	for _, id := range []uuid.UUID{w.a, w.b} {
		require.NoError(t, w.s.CreateTenant(ctx, model.Tenant{ID: id, Domain: id.String() + ".example.com", IsActive: true}))
	}
	parts, err := w.s.GetPartitions(ctx, w.a)
	require.NoError(t, err)
	w.partA = parts[0].ID
	parts, err = w.s.GetPartitions(ctx, w.b)
	require.NoError(t, err)
	w.partB = parts[0].ID
	second, err := w.s.CreatePartition(ctx, w.a, "Second", "second")
	require.NoError(t, err)
	w.partA2 = second.ID
	// The memory store numbers the partitions of each tenant from 1, where the database numbers them all together, so the
	// partition of B that A can be tested against has to be a number A does not have.
	for _, alias := range []string{"b2", "b3"} {
		extra, err := w.s.CreatePartition(ctx, w.b, alias, alias)
		require.NoError(t, err)
		w.partBOnly = extra.ID
	}
	return w
}

func (w idpWorld) save(t *testing.T, tenant uuid.UUID, p model.IdentityProvider) model.IdentityProvider {
	t.Helper()
	require.NoError(t, w.s.CreateIdentityProvider(context.Background(), tenant, p))
	return p
}

func aliasesOf(providers []model.IdentityProvider) []string {
	out := make([]string, 0, len(providers))
	for _, p := range providers {
		out = append(out, p.Alias)
	}
	return out
}

func TestIdentityProvider_AliasLookupFindsTheProviderOfTheTenantOnlyAndReturnsACopy(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	admin := w.save(t, w.a, provider(w.a, model.AdminSSOAliasName, model.OpenIDConnectIDPType, w.partA2))
	w.save(t, w.a, provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA))
	w.save(t, w.b, provider(w.b, "only-b", model.OpenIDConnectIDPType, w.partB))

	got, err := w.s.GetIdentityProviderByAlias(ctx, w.a, model.AdminSSOAliasName)
	require.NoError(t, err)
	assert.Equal(t, admin.ID, got.ID)
	assert.Equal(t, w.partA2, got.PartitionID)

	miss, err := w.s.GetIdentityProviderByAlias(ctx, w.a, "nope")
	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
	assert.Nil(t, miss, "a miss is an error and never a nil provider")
	_, err = w.s.GetIdentityProviderByAlias(ctx, w.a, "only-b")
	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound, "another tenant's alias is not found")

	got.Enabled = false
	again, _ := w.s.GetIdentityProviderByAlias(ctx, w.a, model.AdminSSOAliasName)
	assert.True(t, again.Enabled, "changing a result must not change the store")
}

// The store enforces the same tenant-wide alias key as the database, and an upsert resolves a provider by its own key.
func TestIdentityProvider_AnAliasIsUniqueInTheTenantAndSavingTheSameProviderAgainIsAnUpdate(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	orig := w.save(t, w.a, provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA))

	for name, clash := range map[string]model.IdentityProvider{
		"another type":      provider(w.a, "corp", model.UsernamePasswordIDPType, w.partA),
		"another partition": provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA2),
		"both":              provider(w.a, "corp", model.UsernamePasswordIDPType, w.partA2),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, w.a, clash), port.ErrAliasAlreadyExists)
		})
	}
	w.save(t, w.b, provider(w.b, "corp", model.OpenIDConnectIDPType, w.partB))

	t.Run("the same id with a new name is an update", func(t *testing.T) {
		orig.Name = "Renamed"
		require.NoError(t, w.s.CreateIdentityProvider(ctx, w.a, orig))
		got, _ := w.s.GetIdentityProviderByUUID(ctx, w.a, orig.ID)
		assert.Equal(t, "Renamed", got.Name)
	})

	t.Run("a new id for the same key updates the old row and keeps its id and creation time", func(t *testing.T) {
		before, _ := w.s.GetIdentityProviderByUUID(ctx, w.a, orig.ID)
		replacement := provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA)
		replacement.Name, replacement.Enabled, replacement.Issuer = "Second", false, "https://issuer.example"
		require.NoError(t, w.s.CreateIdentityProvider(ctx, w.a, replacement))

		all, _ := w.s.GetIdentityProviders(ctx, w.a)
		require.Len(t, all, 1, "still one row")
		assert.Equal(t, orig.ID, all[0].ID, "the old id stays: the new one is not stored")
		assert.Equal(t, "Second", all[0].Name)
		assert.False(t, all[0].Enabled)
		assert.Equal(t, "https://issuer.example", all[0].Issuer, "the issuer is stored as given")
		assert.Equal(t, before.CreatedAt, all[0].CreatedAt)
		assert.False(t, before.CreatedAt.IsZero(), "a new provider is stamped")
		assert.True(t, all[0].UpdatedAt.After(before.UpdatedAt), "and the update is dated after the first save")
	})

	t.Run("an id that is taken is refused, whatever the alias", func(t *testing.T) {
		clash := provider(w.a, "renamed-alias", model.OpenIDConnectIDPType, w.partA)
		clash.ID = orig.ID
		require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, w.a, clash), port.ErrAlreadyExists)
	})

	t.Run("the system flag is a one-way ratchet", func(t *testing.T) {
		flagged := provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA)
		flagged.IsSystem = true
		w.save(t, w.a, flagged)
		unflagged := provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA)
		w.save(t, w.a, unflagged)
		got, _ := w.s.GetIdentityProviderByAlias(ctx, w.a, "corp")
		assert.True(t, got.IsSystem)
	})
}

func TestIdentityProvider_ATenantThatDoesNotExistOrAPartitionOfAnotherTenantIsRefused(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	ghost := uuid.New()

	require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, ghost, provider(ghost, "g", model.OpenIDConnectIDPType, w.partA)), port.ErrTenantNotFound)
	list, err := w.s.GetIdentityProviders(ctx, ghost)
	require.NoError(t, err)
	assert.Empty(t, list, "nothing was stored for it")

	require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, w.a, provider(w.a, "p", model.OpenIDConnectIDPType, 999_999)), port.ErrPartitionNotFound, "a partition that does not exist")
	require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, w.a, provider(w.a, "cross", model.OpenIDConnectIDPType, w.partBOnly)), port.ErrPartitionNotFound, "the partition of another tenant")
	pw, err := w.s.GetPartitionsWithProviders(ctx, w.b)
	require.NoError(t, err)
	for _, p := range pw {
		assert.Empty(t, p.Providers, "so it never shows up in the sign-in choices of that tenant")
	}
}

// What a caller is handed is ordered and scoped as the database orders and scopes it.
func TestIdentityProvider_ListsAreScopedToTheTenantAndOrderedByAlias(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	for _, a := range []string{"zz", "aa", "mm"} {
		w.save(t, w.a, provider(w.a, a, model.OpenIDConnectIDPType, w.partA))
	}
	off := provider(w.a, "off", model.OpenIDConnectIDPType, w.partA)
	off.Enabled = false
	w.save(t, w.a, off)
	local := w.save(t, w.a, provider(w.a, "local", model.UsernamePasswordIDPType, w.partA2))
	w.save(t, w.b, provider(w.b, "aa", model.OpenIDConnectIDPType, w.partB))

	enabled, err := w.s.GetEnabledIdentityProviders(ctx, w.a)
	require.NoError(t, err)
	assert.Equal(t, []string{"aa", "local", "mm", "zz"}, aliasesOf(enabled), "only the enabled ones, by alias")

	all, err := w.s.GetIdentityProviders(ctx, w.a)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"aa", "local", "mm", "off", "zz"}, aliasesOf(all))
	for i := 1; i < len(all); i++ {
		assert.False(t, all[i].CreatedAt.After(all[i-1].CreatedAt), "newest first")
	}

	none, err := w.s.GetEnabledIdentityProviders(ctx, uuid.New())
	require.NoError(t, err, "a tenant that does not exist has no providers; it is not an error")
	assert.Empty(t, none)

	byType, err := w.s.GetIdentityProvidersByTypeAndPartition(ctx, w.a, w.partA, model.OpenIDConnectIDPType)
	require.NoError(t, err)
	assert.Equal(t, []string{"aa", "mm", "off", "zz"}, aliasesOf(byType), "one type in one partition, enabled or not, by alias")
	wildcard, err := w.s.GetIdentityProvidersByTypeAndPartition(ctx, w.a, 0, model.OpenIDConnectIDPType)
	require.NoError(t, err)
	assert.Empty(t, wildcard, "partition 0 is not a wildcard: there is no such partition")

	byIDs, err := w.s.GetIdentityProvidersByUUIDs(ctx, w.a, []uuid.UUID{local.ID, uuid.New(), all[0].ID})
	require.NoError(t, err)
	assert.Len(t, byIDs, 2, "an id that is not a provider of the tenant is left out")
	nothing, err := w.s.GetIdentityProvidersByUUIDs(ctx, w.a, nil)
	require.NoError(t, err)
	assert.Empty(t, nothing)

	one, err := w.s.GetIdentityProviderByUUID(ctx, w.a, local.ID)
	require.NoError(t, err)
	assert.Equal(t, "local", one.Alias)
	_, err = w.s.GetIdentityProviderByUUID(ctx, w.b, local.ID)
	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound, "the provider of another tenant is not found")
}

// The console shows a partition with the providers a group may allow: a summary of each enabled one.
func TestIdentityProvider_PartitionsListTheirEnabledProvidersAsASummary(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	full := provider(w.a, "corp", model.OpenIDConnectIDPType, w.partA)
	full.Name, full.Config = "Corporate", model.IdentityProviderConfig{ClientID: "secret-client"}
	w.save(t, w.a, full)
	off := provider(w.a, "off", model.OpenIDConnectIDPType, w.partA)
	off.Enabled = false
	w.save(t, w.a, off)
	w.save(t, w.a, provider(w.a, "aa", model.UsernamePasswordIDPType, w.partA))

	for _, alias := range []string{"third", "abc", "fourth"} {
		_, err := w.s.CreatePartition(ctx, w.a, alias, alias)
		require.NoError(t, err)
	}

	pw, err := w.s.GetPartitionsWithProviders(ctx, w.a)

	require.NoError(t, err)
	require.Len(t, pw, 5)
	names := make([]string, 0, len(pw))
	for _, p := range pw {
		names = append(names, p.PartitionName)
	}
	assert.Equal(t, []string{"abc", "default", "fourth", "second", "third"}, names, "by name")
	pw = []model.PartitionWithProviders{pw[1], pw[3]}
	assert.Empty(t, pw[1].Providers, "a partition without providers is listed with none")
	require.Len(t, pw[0].Providers, 2, "the disabled provider is not offered")
	assert.Equal(t, []string{"aa", "corp"}, aliasesOf(pw[0].Providers))
	summary := pw[0].Providers[1]
	assert.Equal(t, full.ID, summary.ID)
	assert.Equal(t, model.OpenIDConnectIDPType, summary.IDPType)
	assert.Empty(t, summary.Name, "only the summary: the name and the configuration are not part of it")
	assert.Empty(t, summary.Config.ClientID)
}

func TestIdentityProvider_DeleteRefusesSystemAndUsedProvidersAndReportsUsage(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	system := provider(w.a, "admin-sso", model.OpenIDConnectIDPType, w.partA)
	system.IsSystem = true
	w.save(t, w.a, system)
	used := w.save(t, w.a, provider(w.a, "used", model.OpenIDConnectIDPType, w.partA))
	free := w.save(t, w.a, provider(w.a, "free", model.OpenIDConnectIDPType, w.partA))
	group := model.ApplicationGroup{ID: uuid.New(), TenantID: w.a, GroupName: "staff", IsEnabled: true, AllowedIDPIDs: []uuid.UUID{used.ID}}
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a, group))
	user := model.UserProfile{ID: uuid.New(), TenantID: w.a, PartitionID: w.partA, PreferredUsername: "u", Email: "u@example.com"}
	require.NoError(t, w.s.SaveUserProfile(ctx, w.a, w.partA, user))
	last := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, w.s.UpsertUserIdentity(ctx, w.a, w.partA, model.UserIdentity{ID: uuid.New(), UserProfileID: user.ID, IdentityProviderID: free.ID, ExternalIdentityID: "x", LastLoginAt: &last}))

	assert.ErrorIs(t, w.s.DeleteIdentityProvider(ctx, w.a, system.ID), port.ErrIdentityProviderNotFound, "a system provider is never deleted")
	assert.ErrorIs(t, w.s.DeleteIdentityProvider(ctx, w.a, used.ID), port.ErrInUse, "a provider a group allows")
	assert.ErrorIs(t, w.s.DeleteIdentityProvider(ctx, w.b, free.ID), port.ErrIdentityProviderNotFound, "another tenant cannot delete it")
	assert.ErrorIs(t, w.s.DeleteIdentityProvider(ctx, uuid.New(), free.ID), port.ErrIdentityProviderNotFound, "nor a tenant that does not exist")

	usage, err := w.s.GetIdentityProviderUsage(ctx, w.a)
	require.NoError(t, err)
	byID := map[uuid.UUID]model.IdentityProviderUsage{}
	for _, u := range usage {
		byID[u.ProviderID] = u
	}
	require.Len(t, byID, 3, "every provider of the tenant, used or not")
	assert.Equal(t, []string{"staff"}, byID[used.ID].GroupNames)
	assert.Equal(t, []uuid.UUID{group.ID}, byID[used.ID].GroupIDs)
	assert.Equal(t, 1, byID[free.ID].LinkedUsers)
	require.NotNil(t, byID[free.ID].LastLoginAt)
	assert.True(t, last.Equal(*byID[free.ID].LastLoginAt))
	assert.NotNil(t, byID[system.ID].GroupNames, "a list, never nil")
	assert.Nil(t, byID[system.ID].LastLoginAt)

	require.NoError(t, w.s.DeleteIdentityProvider(ctx, w.a, free.ID))
	assert.ErrorIs(t, w.s.DeleteIdentityProvider(ctx, w.a, free.ID), port.ErrIdentityProviderNotFound, "deleting twice reports not found")
}

// ---- federated sessions: the upstream tokens of an SSO session ----

func fedSession(tenantID uuid.UUID, partition int64, sessionID string) model.FederatedSession {
	return model.FederatedSession{
		ID: uuid.New(), TenantUUID: tenantID, PartitionID: partition, SessionID: sessionID, IdentityProviderID: uuid.New(),
		UpstreamSubject: "sub-1", UpstreamIDToken: "idt", ExpiresAt: time.Now().Add(time.Hour),
	}
}

func TestFederatedSession_RoundTripsByTheSSOSessionItBelongsTo(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	saved := fedSession(tenantID, 7, "session-1")
	require.NoError(t, s.SaveFederatedSession(ctx, saved))

	got, err := s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "session-1")

	require.NoError(t, err)
	assert.Equal(t, "idt", got.UpstreamIDToken)
	assert.Equal(t, saved.IdentityProviderID, got.IdentityProviderID)
}

func TestFederatedSession_AMissIsAnErrorNeverANilSession(t *testing.T) {
	s := NewStorage("production")

	got, err := s.GetFederatedSessionByLocalSessionID(context.Background(), uuid.New(), 7, "nope")

	require.ErrorIs(t, err, port.ErrSessionNotFound)
	assert.Nil(t, got)
}

func TestFederatedSession_NeverCrossesTenantsOrPartitions(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()
	require.NoError(t, s.SaveFederatedSession(ctx, fedSession(a, 7, "session-1")))

	_, err := s.GetFederatedSessionByLocalSessionID(ctx, b, 7, "session-1")
	require.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant")
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, a, 8, "session-1")
	require.ErrorIs(t, err, port.ErrSessionNotFound, "another partition")
}

func TestFederatedSession_DeleteRemovesOnlyThatSession(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.SaveFederatedSession(ctx, fedSession(tenantID, 7, "one")))
	require.NoError(t, s.SaveFederatedSession(ctx, fedSession(tenantID, 7, "two")))

	require.NoError(t, s.DeleteFederatedSession(ctx, tenantID, 7, "one"))

	_, err := s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "one")
	require.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "two")
	require.NoError(t, err)
	require.NoError(t, s.DeleteFederatedSession(ctx, tenantID, 7, "unknown"), "deleting an unknown session is not an error")
}

func TestFederatedSession_FindByUpstreamSubjectAndPrune(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	live := fedSession(tenantID, 7, "live")
	expired := fedSession(tenantID, 7, "expired")
	expired.UpstreamSubject = "sub-2"
	expired.IdentityProviderID = live.IdentityProviderID
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	require.NoError(t, s.SaveFederatedSession(ctx, live))
	require.NoError(t, s.SaveFederatedSession(ctx, expired))

	found, err := s.FindFederatedSessionByUpstreamSubject(ctx, tenantID, live.IdentityProviderID, "sub-1")
	require.NoError(t, err)
	assert.Equal(t, "live", found.SessionID)
	_, err = s.FindFederatedSessionByUpstreamSubject(ctx, tenantID, live.IdentityProviderID, "nobody")
	require.ErrorIs(t, err, port.ErrSessionNotFound)

	removed, err := s.PruneExpiredFederatedSessions(ctx, time.Now())

	require.NoError(t, err)
	assert.Equal(t, int64(1), removed)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "expired")
	require.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "live")
	require.NoError(t, err)
}
