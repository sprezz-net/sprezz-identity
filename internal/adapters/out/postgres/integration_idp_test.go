package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIntegration_IdentityProviderDeleteHonoursGroupsSystemFlagAndLinks(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "idp.example.com", false)

	group := testGroupRow(tn.id, "staff", false, tn.ssoIDP)
	require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, group))

	t.Run("a provider allowed by a group is reported as in use", func(t *testing.T) {
		assert.ErrorIs(t, s.DeleteIdentityProvider(ctx, tn.id, tn.ssoIDP), port.ErrInUse)
		_, err := s.GetIdentityProviderByUUID(ctx, tn.id, tn.ssoIDP)
		require.NoError(t, err, "the provider is still there")
	})

	t.Run("usage lists the allowing groups", func(t *testing.T) {
		usage, err := s.GetIdentityProviderUsage(ctx, tn.id)
		require.NoError(t, err)
		byID := map[uuid.UUID]model.IdentityProviderUsage{}
		for _, u := range usage {
			byID[u.ProviderID] = u
		}
		assert.Equal(t, []string{"staff"}, byID[tn.ssoIDP].GroupNames)
		assert.Empty(t, byID[tn.localIDP].GroupNames)
		assert.Equal(t, 0, byID[tn.localIDP].LinkedUsers)
		assert.Nil(t, byID[tn.localIDP].LastLoginAt)
	})

	t.Run("a provider that nothing uses is deleted, and deleting twice reports not found", func(t *testing.T) {
		require.NoError(t, s.DeleteIdentityProvider(ctx, tn.id, tn.localIDP))
		assert.ErrorIs(t, s.DeleteIdentityProvider(ctx, tn.id, tn.localIDP), port.ErrIdentityProviderNotFound)
	})
}

func TestIntegration_SystemIdentityProviderIsNeverDeletedBySQL(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "sys.example.com", false)

	system := model.IdentityProvider{
		ID: uuid.New(), TenantID: tn.id, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "admin-sso",
		Name: "Administrative SSO", PartitionID: tn.partition, Issuer: "https://sys.example.com", IsSystem: true,
	}
	require.NoError(t, s.CreateIdentityProvider(ctx, tn.id, system))

	assert.ErrorIs(t, s.DeleteIdentityProvider(ctx, tn.id, system.ID), port.ErrIdentityProviderNotFound)
	got, err := s.GetIdentityProviderByUUID(ctx, tn.id, system.ID)
	require.NoError(t, err)
	assert.True(t, got.IsSystem)

	t.Run("an upsert can never clear the flag", func(t *testing.T) {
		system.IsSystem = false
		system.Name = "Renamed"
		require.NoError(t, s.CreateIdentityProvider(ctx, tn.id, system))
		got, err := s.GetIdentityProviderByUUID(ctx, tn.id, system.ID)
		require.NoError(t, err)
		assert.True(t, got.IsSystem, "the flag is a one-way ratchet")
		assert.Equal(t, "Renamed", got.Name)
	})

	t.Run("the flag is returned by every read path", func(t *testing.T) {
		all, err := s.GetIdentityProviders(ctx, tn.id)
		require.NoError(t, err)
		flagged := 0
		for _, p := range all {
			if p.IsSystem {
				flagged++
			}
		}
		assert.Equal(t, 1, flagged)
	})
}

func TestIntegration_Migration00030FlagsExistingBootstrapProviders(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	admin := seedTenant(t, s, "admin.example.com", true)
	customer := seedTenant(t, s, "customer.example.com", false)

	// Rows written before the migration carry no flag; apply its UPDATE to them the way an upgrade does.
	_, err := s.pool.Exec(ctx, `UPDATE identity_providers SET is_system = FALSE`)
	require.NoError(t, err)
	_, err = s.pool.Exec(ctx, `
		UPDATE identity_providers SET is_system = TRUE
		WHERE (alias_name = 'admin-sso' AND idp_type = 'oidc')
		   OR (idp_type = 'username-password' AND tenant_id IN (SELECT id FROM tenants WHERE is_system))`)
	require.NoError(t, err)

	adminLocal, err := s.GetIdentityProviderByUUID(ctx, admin.id, admin.localIDP)
	require.NoError(t, err)
	assert.True(t, adminLocal.IsSystem, "the admin tenant's local provider is protected")

	customerLocal, err := s.GetIdentityProviderByUUID(ctx, customer.id, customer.localIDP)
	require.NoError(t, err)
	assert.False(t, customerLocal.IsSystem, "a customer tenant's local provider stays editable")

	customerSSO, err := s.GetIdentityProviderByUUID(ctx, customer.id, customer.ssoIDP)
	require.NoError(t, err)
	assert.False(t, customerSSO.IsSystem, "only admin-sso is protected, not other federated providers")
}

func newAliasProvider(tn seededTenant, alias, idpType string, partition int64) model.IdentityProvider {
	return model.IdentityProvider{
		ID: uuid.New(), TenantID: tn.id, IDPType: idpType, Enabled: true, Alias: alias, Name: alias, PartitionID: partition,
		// Unique per provider (tenant, partition and issuer are a key of their own), so only the alias can clash.
		Issuer: "https://" + uuid.NewString() + ".example.com",
	}
}

// idp_hint, the login page and the console resolve a provider by alias alone, so the database keeps the alias
// unique in the whole tenant, whatever the type or the partition.
func TestIntegration_ProviderAliasIsUniqueInTheWholeTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "alias.example.com", false) // providers "username-password" and "corp" in the default partition
	other := seedTenant(t, s, "other.alias.example.com", false)

	extraPartition, err := s.CreatePartition(ctx, tn.id, "Second", "second")
	require.NoError(t, err)

	for name, clash := range map[string]model.IdentityProvider{
		"same type and partition":      newAliasProvider(tn, "corp", model.OpenIDConnectIDPType, tn.partition),
		"same type, another partition": newAliasProvider(tn, "corp", model.OpenIDConnectIDPType, extraPartition.ID),
		"another type, same partition": newAliasProvider(tn, "corp", model.UsernamePasswordIDPType, tn.partition),
		"another type and partition":   newAliasProvider(tn, "corp", model.UsernamePasswordIDPType, extraPartition.ID),
	} {
		t.Run(name, func(t *testing.T) {
			clash.ID = uuid.New()
			// The first case is the upsert of the very same row (same tenant, partition, type and alias), which stays an update.
			err := s.CreateIdentityProvider(ctx, tn.id, clash)
			if name == "same type and partition" {
				require.NoError(t, err, "the upsert key is unchanged: saving a provider again updates it")
				return
			}
			require.ErrorIs(t, err, port.ErrAliasAlreadyExists)
		})
	}

	require.NoError(t, s.CreateIdentityProvider(ctx, other.id, newAliasProvider(other, "shared", model.OpenIDConnectIDPType, other.partition)))
	require.NoError(t, s.CreateIdentityProvider(ctx, tn.id, newAliasProvider(tn, "shared", model.OpenIDConnectIDPType, tn.partition)), "another tenant may use the same alias")
}

func TestIntegration_GetIdentityProviderByAlias(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "byalias.example.com", false)
	other := seedTenant(t, s, "other.byalias.example.com", false)

	got, err := s.GetIdentityProviderByAlias(ctx, tn.id, "corp")
	require.NoError(t, err)
	assert.Equal(t, tn.ssoIDP, got.ID)
	assert.Equal(t, tn.partition, got.PartitionID)

	_, err = s.GetIdentityProviderByAlias(ctx, tn.id, "nope")
	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)

	other2, err := s.GetIdentityProviderByAlias(ctx, other.id, "corp")
	require.NoError(t, err)
	assert.Equal(t, other.ssoIDP, other2.ID, "each tenant resolves its own provider")
}

// The providers of a tenant are what the sign-in pages offer and what a group allows. memory_idp_alias_test.go asks the same
// of the memory adapter, which stands in for this one in the service tests.

// idpWorld is two tenants, the first with a second partition, so that nothing can cross over unseen.
type idpWorld struct {
	s      *PostgresStorage
	a, b   seededTenant
	partA2 int64
}

func newIdpWorld(t *testing.T) idpWorld {
	t.Helper()
	s := newIntegrationStorage(t)
	w := idpWorld{s: s, a: seedTenant(t, s, "a.idp.example.com", false), b: seedTenant(t, s, "b.idp.example.com", false)}
	second, err := s.CreatePartition(context.Background(), w.a.id, "Second", "second")
	require.NoError(t, err)
	w.partA2 = second.ID
	return w
}

func (w idpWorld) provider(tn seededTenant, alias, idpType string, partition int64) model.IdentityProvider {
	return model.IdentityProvider{ID: uuid.New(), TenantID: tn.id, Alias: alias, Name: alias, IDPType: idpType, PartitionID: partition, Enabled: true}
}

func (w idpWorld) save(t *testing.T, tn seededTenant, p model.IdentityProvider) model.IdentityProvider {
	t.Helper()
	require.NoError(t, w.s.CreateIdentityProvider(context.Background(), tn.id, p))
	return p
}

func idpAliases(providers []model.IdentityProvider) []string {
	out := make([]string, 0, len(providers))
	for _, p := range providers {
		out = append(out, p.Alias)
	}
	return out
}

func TestIntegration_AProviderKeepsEveryFieldAndASaveOfTheSameKeyIsAnUpdate(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	in := w.provider(w.a, "corp2", model.OpenIDConnectIDPType, w.a.partition)
	in.Name, in.Issuer, in.IsSystem = "Corporate", "https://issuer.example", false
	in.Config = model.IdentityProviderConfig{ClientID: "c1", DiscoveryEndpoint: "https://issuer.example/.well-known/openid-configuration", Scopes: []string{"openid", "email"}, PkceEnabled: true, AAL: 2}
	w.save(t, w.a, in)

	got, err := w.s.GetIdentityProviderByUUID(ctx, w.a.id, in.ID)
	require.NoError(t, err)
	assert.Equal(t, in.Name, got.Name)
	assert.Equal(t, in.Issuer, got.Issuer, "the issuer is stored as given")
	assert.Equal(t, w.a.id, got.TenantID)
	assert.Equal(t, in.Config.ClientID, got.Config.ClientID)
	assert.Equal(t, in.Config.DiscoveryEndpoint, got.Config.DiscoveryEndpoint)
	assert.Equal(t, in.Config.Scopes, got.Config.Scopes)
	assert.True(t, got.Config.PkceEnabled)
	assert.Equal(t, 2, got.Config.AAL)
	assert.False(t, got.CreatedAt.IsZero())

	t.Run("a new id for the same key updates the old row and keeps its id and creation time", func(t *testing.T) {
		stamp := got.UpdatedAt
		time.Sleep(1100 * time.Millisecond)
		replacement := w.provider(w.a, "corp2", model.OpenIDConnectIDPType, w.a.partition)
		replacement.Name, replacement.Enabled = "Second", false
		w.save(t, w.a, replacement)

		byAlias, err := w.s.GetIdentityProviderByAlias(ctx, w.a.id, "corp2")
		require.NoError(t, err)
		assert.Equal(t, in.ID, byAlias.ID, "the old id stays")
		assert.Equal(t, "Second", byAlias.Name)
		assert.False(t, byAlias.Enabled)
		assert.True(t, byAlias.CreatedAt.Equal(got.CreatedAt))
		assert.True(t, byAlias.UpdatedAt.After(stamp), "the update is dated")
	})

	t.Run("an id that is taken is refused, whatever the alias", func(t *testing.T) {
		clash := w.provider(w.a, "another-alias", model.OpenIDConnectIDPType, w.a.partition)
		clash.ID = in.ID
		require.Error(t, w.s.CreateIdentityProvider(ctx, w.a.id, clash))
	})

	t.Run("the system flag is a one-way ratchet", func(t *testing.T) {
		flagged := w.provider(w.a, "corp2", model.OpenIDConnectIDPType, w.a.partition)
		flagged.IsSystem = true
		w.save(t, w.a, flagged)
		w.save(t, w.a, w.provider(w.a, "corp2", model.OpenIDConnectIDPType, w.a.partition))
		after, _ := w.s.GetIdentityProviderByAlias(ctx, w.a.id, "corp2")
		assert.True(t, after.IsSystem)
	})
}

// A provider belongs to a tenant that exists and to a partition of that tenant. The key that said so used to be only
// partition_id -> partitions(id), so a provider of one tenant could be put in the partition of another and then showed up in
// that tenant's sign-in choices (migration 00041).
func TestIntegration_ATenantThatDoesNotExistOrAPartitionOfAnotherTenantIsRefused(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	ghost := uuid.New()

	require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, ghost, w.provider(w.a, "g", model.OpenIDConnectIDPType, w.a.partition)), port.ErrTenantNotFound,
		"a tenant that does not exist is an error, not a silent no-op")
	require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, w.a.id, w.provider(w.a, "p", model.OpenIDConnectIDPType, 999_999)), port.ErrPartitionNotFound, "a partition that does not exist")
	require.ErrorIs(t, w.s.CreateIdentityProvider(ctx, w.a.id, w.provider(w.a, "cross", model.OpenIDConnectIDPType, w.b.partition)), port.ErrPartitionNotFound, "the partition of another tenant")

	pw, err := w.s.GetPartitionsWithProviders(ctx, w.b.id)
	require.NoError(t, err)
	for _, p := range pw {
		assert.Equal(t, []string{"corp", "username-password"}, idpAliases(p.Providers), "B's partition offers only B's own providers")
	}
}

// What a caller is handed is ordered and scoped to its tenant.
func TestIntegration_ProviderListsAreScopedToTheTenantAndOrderedByAlias(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	for _, a := range []string{"zz", "aa", "mm"} {
		w.save(t, w.a, w.provider(w.a, a, model.OpenIDConnectIDPType, w.a.partition))
	}
	off := w.provider(w.a, "off", model.OpenIDConnectIDPType, w.a.partition)
	off.Enabled = false
	w.save(t, w.a, off)
	local2 := w.save(t, w.a, w.provider(w.a, "local2", model.UsernamePasswordIDPType, w.partA2))
	w.save(t, w.b, w.provider(w.b, "aa", model.OpenIDConnectIDPType, w.b.partition))

	enabled, err := w.s.GetEnabledIdentityProviders(ctx, w.a.id)
	require.NoError(t, err)
	assert.Equal(t, []string{"aa", "corp", "local2", "mm", "username-password", "zz"}, idpAliases(enabled), "only the enabled ones, by alias")

	all, err := w.s.GetIdentityProviders(ctx, w.a.id)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"aa", "corp", "local2", "mm", "off", "username-password", "zz"}, idpAliases(all))
	for i := 1; i < len(all); i++ {
		assert.False(t, all[i].CreatedAt.After(all[i-1].CreatedAt), "newest first")
	}

	none, err := w.s.GetEnabledIdentityProviders(ctx, uuid.New())
	require.NoError(t, err, "a tenant that does not exist has no providers")
	assert.Empty(t, none)

	byType, err := w.s.GetIdentityProvidersByTypeAndPartition(ctx, w.a.id, w.a.partition, model.OpenIDConnectIDPType)
	require.NoError(t, err)
	assert.Equal(t, []string{"aa", "corp", "mm", "off", "zz"}, idpAliases(byType), "one type in one partition, enabled or not, by alias")
	wildcard, err := w.s.GetIdentityProvidersByTypeAndPartition(ctx, w.a.id, 0, model.OpenIDConnectIDPType)
	require.NoError(t, err)
	assert.Empty(t, wildcard, "partition 0 is not a wildcard: there is no such partition")

	byIDs, err := w.s.GetIdentityProvidersByUUIDs(ctx, w.a.id, []uuid.UUID{local2.ID, uuid.New(), w.a.localIDP})
	require.NoError(t, err)
	assert.Equal(t, []string{"local2", "username-password"}, idpAliases(byIDs), "an id that is not a provider of the tenant is left out, the rest by alias")
	nothing, err := w.s.GetIdentityProvidersByUUIDs(ctx, w.a.id, nil)
	require.NoError(t, err)
	assert.Empty(t, nothing)

	_, err = w.s.GetIdentityProviderByUUID(ctx, w.b.id, local2.ID)
	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound, "the provider of another tenant is not found")
}

func TestIntegration_PartitionsListTheirEnabledProvidersAsASummary(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	full := w.provider(w.a, "aa-oidc", model.OpenIDConnectIDPType, w.a.partition)
	full.Name, full.Config = "Corporate", model.IdentityProviderConfig{ClientID: "secret-client"}
	w.save(t, w.a, full)
	off := w.provider(w.a, "off", model.OpenIDConnectIDPType, w.a.partition)
	off.Enabled = false
	w.save(t, w.a, off)

	pw, err := w.s.GetPartitionsWithProviders(ctx, w.a.id)

	require.NoError(t, err)
	require.Len(t, pw, 2)
	assert.Equal(t, "default", pw[0].PartitionName, "by name")
	assert.Equal(t, "second", pw[1].PartitionName)
	assert.Empty(t, pw[1].Providers, "a partition without providers is listed with none")
	assert.Equal(t, []string{"aa-oidc", "corp", "username-password"}, idpAliases(pw[0].Providers), "the disabled provider is not offered")
	summary := pw[0].Providers[0]
	assert.Equal(t, full.ID, summary.ID)
	assert.Equal(t, model.OpenIDConnectIDPType, summary.IDPType)
	assert.Empty(t, summary.Name, "only the summary: the name and the configuration are not part of it")
	assert.Empty(t, summary.Config.ClientID)
}

// A provider with a configuration that cannot be read is reported by the reads that name it, and left out of a list rather
// than hiding every other provider of the tenant.
func TestIntegration_AProviderWithAnUnreadableConfigurationIsReportedWhereItIsNamed(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	_, err := w.s.pool.Exec(ctx, `UPDATE identity_providers SET config = '{"ial":"x"}'::jsonb WHERE id = $1`, w.a.ssoIDP)
	require.NoError(t, err)

	_, err = w.s.GetIdentityProviderByUUID(ctx, w.a.id, w.a.ssoIDP)
	assert.Error(t, err, "by id")
	_, err = w.s.GetIdentityProviderByAlias(ctx, w.a.id, "corp")
	assert.Error(t, err, "by alias")
	all, err := w.s.GetIdentityProviders(ctx, w.a.id)
	require.NoError(t, err)
	assert.Len(t, all, 2, "a list still has every provider")
	byType, err := w.s.GetIdentityProvidersByTypeAndPartition(ctx, w.a.id, w.a.partition, model.OpenIDConnectIDPType)
	require.NoError(t, err)
	assert.Empty(t, byType, "a lookup that feeds the sign-in leaves the provider out")
}

func TestIntegration_ProviderUsageReportsUsersGroupsAndTheLastSignInOfEveryProvider(t *testing.T) {
	w := newIdpWorld(t)
	ctx := context.Background()
	group := testGroupRow(w.a.id, "staff", false, w.a.ssoIDP)
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a.id, group))
	user := model.UserProfile{ID: uuid.New(), TenantID: w.a.id, PartitionID: w.a.partition, PreferredUsername: "u", Email: "u@example.com", LifecycleState: model.LifecycleActivated}
	require.NoError(t, w.s.SaveUserProfile(ctx, w.a.id, w.a.partition, user))
	last := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, w.s.UpsertUserIdentity(ctx, w.a.id, w.a.partition, model.UserIdentity{ID: uuid.New(), UserProfileID: user.ID, IdentityProviderID: w.a.localIDP, ExternalIdentityID: "x", LastLoginAt: &last, CoupledAt: time.Now()}))

	usage, err := w.s.GetIdentityProviderUsage(ctx, w.a.id)

	require.NoError(t, err)
	byID := map[uuid.UUID]model.IdentityProviderUsage{}
	for _, u := range usage {
		byID[u.ProviderID] = u
	}
	require.Len(t, byID, 2, "every provider of the tenant, used or not")
	assert.Equal(t, 1, byID[w.a.localIDP].LinkedUsers)
	require.NotNil(t, byID[w.a.localIDP].LastLoginAt)
	assert.True(t, last.Equal(*byID[w.a.localIDP].LastLoginAt))
	assert.Equal(t, []string{"staff"}, byID[w.a.ssoIDP].GroupNames)
	assert.Equal(t, []uuid.UUID{group.ID}, byID[w.a.ssoIDP].GroupIDs)
	assert.NotNil(t, byID[w.a.localIDP].GroupNames, "a list, never nil")
	assert.Nil(t, byID[w.a.ssoIDP].LastLoginAt)
}

// Migration 00033 refuses to run on data that already breaks the rule, and says which tenant and alias.
func TestIntegration_Migration00033RefusesExistingDuplicateAliases(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()

	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 32))

	_, err := pool.Exec(ctx, `INSERT INTO tenants (name, domain_name) VALUES ('Dup', 'dup.example.com')`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO partitions (tenant_id, name, alias_name) SELECT id, 'One', 'one' FROM tenants WHERE domain_name = 'dup.example.com'`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO partitions (tenant_id, name, alias_name) SELECT id, 'Two', 'two' FROM tenants WHERE domain_name = 'dup.example.com'`)
	require.NoError(t, err)
	for _, partition := range []string{"one", "two"} {
		_, err = pool.Exec(ctx, `
			INSERT INTO identity_providers (tenant_id, idp_type, alias_name, name, partition_id, config, enabled)
			SELECT t.id, 'oidc', 'clash', 'Clash', p.id, '{}'::jsonb, TRUE
			FROM tenants t JOIN partitions p ON p.tenant_id = t.id WHERE t.domain_name = 'dup.example.com' AND p.alias_name = $1`, partition)
		require.NoError(t, err)
	}

	err = goose.UpContext(ctx, db, "migrations")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "dup.example.com")
	assert.Contains(t, err.Error(), "clash")
	assert.Contains(t, err.Error(), "rename all but one")
}

func TestIntegration_Migration00033AppliesToCleanDataAndRollsBack(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()

	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	// Test this migration alone: later migrations are not its business.
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 33))

	var constraints int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.conname = 'uq_identity_providers_tenant_alias' AND n.nspname = current_schema()`).Scan(&constraints))
	assert.Equal(t, 1, constraints)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 32))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.conname = 'uq_identity_providers_tenant_alias' AND n.nspname = current_schema()`).Scan(&constraints))
	assert.Equal(t, 0, constraints, "the rollback removes the tenant-wide key")
}

// Migration 00041 makes the partition of a provider a partition of the provider's own tenant. It refuses to run on a
// provider that is in a partition of another tenant, and says which one; on clean data it keeps every provider and closes
// the hole, and the rollback restores the single-column key.
func TestIntegration_Migration00041KeepsAProviderInThePartitionOfItsOwnTenant(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 40))

	for _, domain := range []string{"one.example.com", "two.example.com"} {
		_, err := pool.Exec(ctx, `INSERT INTO tenants (name, domain_name) VALUES ($1, $1)`, domain)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `INSERT INTO partitions (tenant_id, name, alias_name) SELECT id, 'P', 'p' FROM tenants WHERE domain_name = $1`, domain)
		require.NoError(t, err)
	}
	insertProvider := func(tenantDomain, partitionOfDomain, alias string) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO identity_providers (tenant_id, idp_type, alias_name, name, partition_id, config, enabled)
			SELECT t.id, 'oidc', $3, $3, p.id, '{}'::jsonb, TRUE
			FROM tenants t, partitions p JOIN tenants pt ON pt.id = p.tenant_id
			WHERE t.domain_name = $1 AND pt.domain_name = $2`, tenantDomain, partitionOfDomain, alias)
		return err
	}
	require.NoError(t, insertProvider("one.example.com", "one.example.com", "fine"))
	require.NoError(t, insertProvider("one.example.com", "two.example.com", "stray"), "before 00041 the database allows it")

	err := goose.UpToContext(ctx, db, "migrations", 41)
	require.Error(t, err, "existing data that breaks the rule stops the migration")
	assert.Contains(t, err.Error(), "stray")
	assert.Contains(t, err.Error(), "one.example.com")
	assert.Contains(t, err.Error(), "move or delete it")

	_, err = pool.Exec(ctx, `DELETE FROM identity_providers WHERE alias_name = 'stray'`)
	require.NoError(t, err)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 41))

	var kept int
	require.NoError(t, pool.QueryRow(ctx, `SELECT COUNT(*) FROM identity_providers`).Scan(&kept))
	assert.Equal(t, 1, kept, "the provider that was fine is still there")
	assert.Error(t, insertProvider("one.example.com", "two.example.com", "stray-again"), "after: the partition of another tenant is refused")
	assert.NoError(t, insertProvider("two.example.com", "two.example.com", "own"), "and a partition of its own tenant is accepted")

	_, err = pool.Exec(ctx, `DELETE FROM partitions WHERE tenant_id = (SELECT id FROM tenants WHERE domain_name = 'two.example.com')`)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT COUNT(*) FROM identity_providers`).Scan(&kept))
	assert.Equal(t, 1, kept, "deleting a partition still deletes the providers in it")

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 40))
	var keys int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.conname = 'fk_identity_providers_partition' AND n.nspname = current_schema()`).Scan(&keys))
	assert.Equal(t, 1, keys, "the rollback restores the single-column key")
}

// Migration 00034 turns single logout on for the admin-sso providers that existed before the setting did, and
// derives their end-session endpoint from the discovery document they already hold.
func TestIntegration_Migration00034EnablesSingleLogoutOnExistingAdminSSOProviders(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()

	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 33))

	_, err := pool.Exec(ctx, `INSERT INTO tenants (name, domain_name) VALUES ('T', 't.example.com')`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO partitions (tenant_id, name, alias_name) SELECT id, 'Admin', 'sprezz_admin' FROM tenants`)
	require.NoError(t, err)
	insert := func(alias, idpType, config string) {
		_, err := pool.Exec(ctx, `
			INSERT INTO identity_providers (tenant_id, idp_type, alias_name, name, partition_id, config, enabled)
			SELECT t.id, $1, $2, $2, p.id, $3::jsonb, TRUE FROM tenants t JOIN partitions p ON p.tenant_id = t.id`, idpType, alias, config)
		require.NoError(t, err)
	}
	insert("admin-sso", "oidc", `{"discovery_endpoint": "http://localhost:8100/.well-known/openid-configuration"}`)
	insert("corp", "oidc", `{"discovery_endpoint": "https://idp.example.com/.well-known/openid-configuration"}`)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	read := func(alias, key string) string {
		var value *string
		require.NoError(t, pool.QueryRow(ctx, `SELECT config->>$2 FROM identity_providers WHERE alias_name = $1`, alias, key).Scan(&value))
		if value == nil {
			return ""
		}
		return *value
	}
	assert.Equal(t, "true", read("admin-sso", "slo_enabled"))
	assert.Equal(t, "http://localhost:8100/oauth/logout", read("admin-sso", "end_session_endpoint"))
	assert.Equal(t, "http://localhost:8100/.well-known/openid-configuration", read("admin-sso", "discovery_endpoint"), "the rest of the config is kept")
	assert.Empty(t, read("corp", "slo_enabled"), "only the console's provider is changed")
	assert.Empty(t, read("corp", "end_session_endpoint"))
}
