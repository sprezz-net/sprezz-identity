package postgres

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bootstrapTestAdminDomain = "admin.example.com"

func newBootstrapService(t *testing.T, s *PostgresStorage) *service.TenantBootstrapService {
	t.Helper()
	clock := portmock.NewMockClock(time.Now())
	idps := service.NewIdentityProviderService(s, s, portmock.NewCryptoMock(minimock.NewController(t)), clock, nil)
	tenants := service.NewTenantService(s, s, clock, idps, "unittest", bootstrapTestAdminDomain)
	return service.NewTenantBootstrapService(s, s, tenants, clock, "unittest")
}

// A tenant whose creation stopped halfway (before it ran in one transaction) has its row and its default partition and
// nothing else. The bootstrap that runs at every start completes it, in the real database.
func TestIntegration_BootstrapCompletesAnAdministrativeTenantThatHasOnlyItsDefaultPartition(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	admin := model.Tenant{
		ID: uuid.New(), Name: "Administrative Tenant", Domain: bootstrapTestAdminDomain, Scheme: "https", IsActive: true, IsSystem: true, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}},
	}
	require.NoError(t, s.CreateTenant(ctx, admin))
	_, err := s.GetPartitionByAlias(ctx, admin.ID, model.AdminPartitionAliasName)
	require.ErrorIs(t, err, port.ErrPartitionNotFound, "the starting point: no administrative partition")

	bootstrap := newBootstrapService(t, s)
	_, err = bootstrap.BootstrapAdminTenant(ctx, bootstrapTestAdminDomain)

	require.NoError(t, err)
	partition, err := s.GetPartitionByAlias(ctx, admin.ID, model.AdminPartitionAliasName)
	require.NoError(t, err, "the partition is created")
	provider, err := s.GetIdentityProviderByAlias(ctx, admin.ID, model.AdminSSOAliasName)
	require.NoError(t, err, "and the provider the console signs in through")
	assert.Equal(t, partition.ID, provider.PartitionID, "in that partition")
	assert.Equal(t, model.OpenIDConnectIDPType, provider.IDPType)
	assert.True(t, provider.IsSystem)
	assert.True(t, provider.Enabled)
	assert.Equal(t, "https://"+bootstrapTestAdminDomain, provider.Issuer)
	assert.NotEmpty(t, provider.Config.TokenEndpoint)

	_, _, _, err = s.GetApplicationByClientID(ctx, admin.ID, "admin_ui")
	assert.NoError(t, err, "the rest of the bootstrap ran on top of it")

	parts, err := s.GetPartitions(ctx, admin.ID)
	require.NoError(t, err)
	require.Len(t, parts, 2, "the default partition and the administrative one")

	_, err = bootstrap.BootstrapAdminTenant(ctx, bootstrapTestAdminDomain)
	require.NoError(t, err, "a start with nothing left to repair does not fail")
	parts, err = s.GetPartitions(ctx, admin.ID)
	require.NoError(t, err)
	assert.Len(t, parts, 2, "and creates nothing twice")
	again, err := s.GetIdentityProviderByAlias(ctx, admin.ID, model.AdminSSOAliasName)
	require.NoError(t, err)
	assert.Equal(t, provider.ID, again.ID, "the provider is the same row")
}

// The partition of a bootstrapped tenant cannot be deleted from under it: the administrative groups point at the
// provider in it, and that reference restricts. This is why the repair above is for a tenant that never had them.
func TestIntegration_ThePartitionOfABootstrappedAdministrativeTenantCannotBeDeleted(t *testing.T) {
	ctx := context.Background()
	s := newIntegrationStorage(t)
	admin, err := newBootstrapService(t, s).BootstrapAdminTenant(ctx, bootstrapTestAdminDomain)
	require.NoError(t, err)
	partition, err := s.GetPartitionByAlias(ctx, admin.ID, model.AdminPartitionAliasName)
	require.NoError(t, err)

	_, err = s.pool.Exec(ctx, `DELETE FROM partitions WHERE id = $1`, partition.ID)

	require.Error(t, err)
	_, err = s.GetPartitionByAlias(ctx, admin.ID, model.AdminPartitionAliasName)
	assert.NoError(t, err, "the partition is still there")
}
