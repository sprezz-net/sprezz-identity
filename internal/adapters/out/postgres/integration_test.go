package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// integrationURL returns the test database URL or skips the test.
//
// Every test works in its own throwaway schema (newSchemaPool) and never touches the tables of the database it
// connects to, but it does connect with the credentials in the URL, so point it at this project's own database
// (dbname "sprezz_identity" in local.yaml), for example:
//
//	SPREZZ_TEST_DATABASE_URL=postgres://<user>:<password>@localhost:5433/sprezz_identity?sslmode=disable
func integrationURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("SPREZZ_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SPREZZ_TEST_DATABASE_URL is not set (see integrationURL for the expected form)")
	}
	return url
}

// newSchemaPool creates an empty, uniquely named schema and returns a pool whose search_path points at it.
// The cleanup function drops the schema again.
func newSchemaPool(t *testing.T, ctx context.Context, url string) (*pgxpool.Pool, func()) {
	t.Helper()
	schema := "it_" + uuid.NewString()[:8]

	admin, err := pgxpool.New(ctx, url)
	require.NoError(t, err)
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)

	cfg, err := pgxpool.ParseConfig(url)
	require.NoError(t, err)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)

	return pool, func() {
		pool.Close()
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	}
}

// seedLegacyInstallation inserts data the way a pre-00029 installation holds it: an admin tenant with the
// bootstrap objects and a customer tenant with its own objects. Raw SQL is used because the application code
// already targets the newer schema.
func seedLegacyInstallation(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	statements := []string{
		`INSERT INTO tenants (name, domain_name) VALUES ('Administrative Tenant', 'admin.example.com'), ('Customer', 'customer.example.com')`,
		`INSERT INTO application_profiles (tenant_id, profile_name, grant_types, response_types, access_token_lifetime, refresh_token_lifetime, id_token_lifetime)
		 SELECT id, 'sprezz_admin_ui_profile', '{authorization_code}', '{code}', '15 minutes', '1 day', '15 minutes' FROM tenants WHERE domain_name = 'admin.example.com'`,
		`INSERT INTO application_profiles (tenant_id, profile_name, grant_types, response_types, access_token_lifetime, refresh_token_lifetime, id_token_lifetime)
		 SELECT id, 'customer-profile', '{authorization_code}', '{code}', '15 minutes', '1 day', '15 minutes' FROM tenants WHERE domain_name = 'customer.example.com'`,
		`INSERT INTO application_groups (tenant_id, group_name, allowed_audiences)
		 SELECT id, 'sprezz_admin_ui_group', '{}' FROM tenants WHERE domain_name = 'admin.example.com'`,
		`INSERT INTO application_groups (tenant_id, group_name, allowed_audiences)
		 SELECT id, 'sprezz_local_admin_group', '{}' FROM tenants WHERE domain_name = 'admin.example.com'`,
		`INSERT INTO application_groups (tenant_id, group_name, allowed_audiences)
		 SELECT id, 'customer-group', '{}' FROM tenants WHERE domain_name = 'customer.example.com'`,
		`INSERT INTO applications (tenant_id, profile_id, group_id, application_name, client_id)
		 SELECT t.id, p.id, g.id, 'Admin Interface', 'admin_ui'
		 FROM tenants t
		 JOIN application_profiles p ON p.tenant_id = t.id AND p.profile_name = 'sprezz_admin_ui_profile'
		 JOIN application_groups g ON g.tenant_id = t.id AND g.group_name = 'sprezz_admin_ui_group'
		 WHERE t.domain_name = 'admin.example.com'`,
		`INSERT INTO applications (tenant_id, profile_id, group_id, application_name, client_id)
		 SELECT t.id, p.id, g.id, 'Customer App', 'customer-app'
		 FROM tenants t
		 JOIN application_profiles p ON p.tenant_id = t.id AND p.profile_name = 'customer-profile'
		 JOIN application_groups g ON g.tenant_id = t.id AND g.group_name = 'customer-group'
		 WHERE t.domain_name = 'customer.example.com'`,
	}
	for _, stmt := range statements {
		_, err := pool.Exec(ctx, stmt)
		require.NoError(t, err, stmt)
	}
}

// newIntegrationStorage connects to the database named by SPREZZ_TEST_DATABASE_URL, applies every migration to a
// fresh schema and returns a storage on it. The test is skipped when the variable is not set, so the normal
// `make test` needs no database.
//
//	docker run -d --rm -e POSTGRES_USER=it -e POSTGRES_PASSWORD=it -e POSTGRES_DB=it -p 55432:5432 postgres:18-alpine
//	SPREZZ_TEST_DATABASE_URL=postgres://it:it@localhost:55432/it make test
func newIntegrationStorage(t *testing.T) *PostgresStorage {
	t.Helper()
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, integrationURL(t))
	t.Cleanup(cleanup)

	require.NoError(t, RunDatabaseMigrations(ctx, pool))
	return NewPostgresStorage(pool, "unittest")
}

type seededTenant struct {
	id        uuid.UUID
	partition int64
	localIDP  uuid.UUID
	ssoIDP    uuid.UUID
}

// seedTenant creates a tenant with its default partition, a local provider and one federated provider.
func seedTenant(t *testing.T, s *PostgresStorage, domain string, system bool) seededTenant {
	t.Helper()
	ctx := context.Background()
	tenant := model.Tenant{
		ID: uuid.New(), Name: domain, Domain: domain, IsActive: true, IsSystem: system, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}},
	}
	require.NoError(t, s.CreateTenant(ctx, tenant))

	parts, err := s.GetPartitions(ctx, tenant.ID)
	require.NoError(t, err)
	require.NotEmpty(t, parts)

	local := model.IdentityProvider{ID: uuid.New(), TenantID: tenant.ID, IDPType: model.UsernamePasswordIDPType, Enabled: true, Alias: "username-password", Name: "Local", PartitionID: parts[0].ID}
	sso := model.IdentityProvider{ID: uuid.New(), TenantID: tenant.ID, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "corp", Name: "Corp", PartitionID: parts[0].ID, Issuer: "https://" + domain + "/idp"}
	require.NoError(t, s.CreateIdentityProvider(ctx, tenant.ID, local))
	require.NoError(t, s.CreateIdentityProvider(ctx, tenant.ID, sso))
	return seededTenant{id: tenant.ID, partition: parts[0].ID, localIDP: local.ID, ssoIDP: sso.ID}
}

func testProfileRow(tenantID uuid.UUID, name string, system bool) model.ApplicationProfile {
	return model.ApplicationProfile{
		ID: uuid.New(), TenantID: tenantID, ProfileName: name, IsEnabled: true, IsSystem: system,
		TokenEndpointAuthMethod: model.AuthMethodClientSecretPost, SigningAlgorithm: model.AlgRS256,
		GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode}, ResponseTypes: []model.ResponseType{model.ResponseTypeCode},
		AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour,
	}
}

func testGroupRow(tenantID uuid.UUID, name string, system bool, idps ...uuid.UUID) model.ApplicationGroup {
	return model.ApplicationGroup{
		ID: uuid.New(), TenantID: tenantID, GroupName: name, IsEnabled: true, IsSystem: system,
		RedirectURI: "https://a.example.com/cb", RedirectURIs: []string{"https://a.example.com/cb"},
		PostLogoutRedirectURIs: []string{"https://a.example.com/bye"},
		FrontChannelLogoutURI:  "https://a.example.com/front", BackChannelLogoutURI: "https://a.example.com/back",
		AllowedScopes: []string{"openid", "email"}, DefaultScopes: []string{"openid"}, AllowedAudiences: []string{},
		AllowedIDPIDs: idps, DefaultIDPID: &idps[0],
	}
}

func TestIntegration_GroupRoundTripKeepsEveryField(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "a.example.com", false)

	want := testGroupRow(tn.id, "partners", false, tn.localIDP, tn.ssoIDP)
	require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, want))

	got, err := s.GetApplicationGroupByID(ctx, tn.id, want.ID)
	require.NoError(t, err)
	assert.Equal(t, want.RedirectURI, got.RedirectURI, "the default redirect URI is persisted")
	assert.Equal(t, want.RedirectURIs, got.RedirectURIs)
	assert.Equal(t, want.FrontChannelLogoutURI, got.FrontChannelLogoutURI)
	assert.Equal(t, want.BackChannelLogoutURI, got.BackChannelLogoutURI)
	assert.ElementsMatch(t, want.AllowedIDPIDs, got.AllowedIDPIDs, "the local provider is stored as a real UUID")
	assert.False(t, got.IsSystem)

	want.GroupName = "renamed"
	want.RedirectURI = "https://b.example.com/cb"
	want.RedirectURIs = []string{"https://b.example.com/cb"}
	want.BackChannelLogoutURI = ""
	want.AllowedIDPIDs = []uuid.UUID{tn.ssoIDP}
	require.NoError(t, s.UpdateApplicationGroup(ctx, tn.id, want))

	got, err = s.GetApplicationGroupByID(ctx, tn.id, want.ID)
	require.NoError(t, err)
	assert.Equal(t, "renamed", got.GroupName)
	assert.Equal(t, "https://b.example.com/cb", got.RedirectURI)
	assert.Empty(t, got.BackChannelLogoutURI, "a cleared field is persisted as cleared")
	assert.Equal(t, []uuid.UUID{tn.ssoIDP}, got.AllowedIDPIDs)

	list, err := s.GetApplicationGroups(ctx, tn.id)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "https://b.example.com/cb", list[0].RedirectURI, "the list query returns the same fields")
}

// What /readyz asks: the database answers.

func TestIntegration_ReadyWhenTheDatabaseAnswers(t *testing.T) {
	s := newIntegrationStorage(t)

	assert.NoError(t, s.Ready(context.Background()))
}

// A pool that has been closed cannot reach the database: that is what a database that went away looks like to the server,
// and the answer is an error, not a hang.
func TestIntegration_NotReadyWhenThePoolCanNoLongerReachTheDatabase(t *testing.T) {
	s := newIntegrationStorage(t)
	s.pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	assert.Error(t, s.Ready(ctx))
}

func TestIntegration_NotReadyWhenTheContextRunsOut(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.Error(t, s.Ready(ctx), "a probe whose time is up is not ready")
}

func TestReady_WithoutAPoolIsNotReady(t *testing.T) {
	require.Error(t, (&PostgresStorage{}).Ready(context.Background()))
}
