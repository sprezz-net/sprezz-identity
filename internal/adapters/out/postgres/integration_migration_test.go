package postgres

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 00029 has a data step that flags the bootstrap rows of an installation created before the flag
// existed. This test builds such an installation (schema at 00028), seeds an admin tenant and a customer tenant,
// migrates forward and checks which rows were flagged.
func TestIntegration_Migration00029FlagsExistingBootstrapRows(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()

	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 28))

	seedLegacyInstallation(t, ctx, pool)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	flagged := func(query string) []string {
		rows, err := pool.Query(ctx, query)
		require.NoError(t, err)
		defer rows.Close()
		var out []string
		for rows.Next() {
			var name string
			require.NoError(t, rows.Scan(&name))
			out = append(out, name)
		}
		return out
	}

	assert.Equal(t, []string{"admin.example.com"}, flagged(`SELECT domain_name FROM tenants WHERE is_system ORDER BY 1`))
	assert.Equal(t, []string{"admin_ui"}, flagged(`SELECT client_id FROM applications WHERE is_system ORDER BY 1`))
	assert.Equal(t, []string{"sprezz_admin_ui_profile"}, flagged(`SELECT profile_name FROM application_profiles WHERE is_system ORDER BY 1`))
	assert.ElementsMatch(t, []string{"sprezz_admin_ui_group", "sprezz_local_admin_group"},
		flagged(`SELECT group_name FROM application_groups WHERE is_system`))
	assert.Equal(t, []string{"customer-app"}, flagged(`SELECT client_id FROM applications WHERE NOT is_system ORDER BY 1`),
		"customer objects stay unflagged")
	assert.Equal(t, []string{"customer-group"}, flagged(`SELECT group_name FROM application_groups WHERE NOT is_system`))
}

// Installations that already ran two nodes against a fresh tenant hold two active keys of an algorithm. Migration 00035
// keeps the newest as the signing key and demotes the rest, so the unique index can be created without losing a key.
func TestIntegration_Migration00035DemotesDuplicateActiveKeysInsteadOfFailing(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 34))

	_, err := pool.Exec(ctx, `INSERT INTO tenants (name, domain_name) VALUES ('T', 'dup.example.com')`)
	require.NoError(t, err)
	for i, kid := range []string{"rsa-old", "rsa-new"} {
		_, err = pool.Exec(ctx, `INSERT INTO tenant_signing_keys (tenant_id, kid, algorithm, encrypted_private_key, public_jwk_json, nonce, is_active_signing, created_at)
			SELECT id, $1, 'RS256', '\x00', '{}', '\x00', TRUE, NOW() + make_interval(secs => $2) FROM tenants WHERE domain_name = 'dup.example.com'`, kid, float64(i))
		require.NoError(t, err)
	}

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	rows, err := pool.Query(ctx, `SELECT kid, is_active_signing, is_active_verification FROM tenant_signing_keys ORDER BY kid`)
	require.NoError(t, err)
	defer rows.Close()
	type state struct{ signing, verifying bool }
	got := map[string]state{}
	for rows.Next() {
		var kid string
		var st state
		require.NoError(t, rows.Scan(&kid, &st.signing, &st.verifying))
		got[kid] = st
	}
	assert.Equal(t, state{signing: true, verifying: true}, got["rsa-new"], "the newest key keeps signing")
	assert.Equal(t, state{signing: false, verifying: true}, got["rsa-old"], "the older one is demoted but still verifies")
}

// Migration 00036 adds demoted_at. Keys demoted before it existed have no date, so they get the moment of the migration:
// every one of them gets a full retention period from the upgrade, and no token is cut off by it.
func TestIntegration_Migration00036DatesTheKeysThatWereDemotedBefore(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 35))

	_, err := pool.Exec(ctx, `INSERT INTO tenants (name, domain_name) VALUES ('T', 'old.example.com')`)
	require.NoError(t, err)
	for kid, signing := range map[string]bool{"rsa-old": false, "rsa-now": true} {
		_, err = pool.Exec(ctx, `INSERT INTO tenant_signing_keys (tenant_id, kid, algorithm, encrypted_private_key, public_jwk_json, nonce, is_active_signing)
			SELECT id, $1, 'RS256', '\x00', '{}', '\x00', $2 FROM tenants WHERE domain_name = 'old.example.com'`, kid, signing)
		require.NoError(t, err)
	}

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	var oldDated, nowDated bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT demoted_at IS NOT NULL AND demoted_at > NOW() - interval '1 minute' FROM tenant_signing_keys WHERE kid = 'rsa-old'`).Scan(&oldDated))
	require.NoError(t, pool.QueryRow(ctx, `SELECT demoted_at IS NOT NULL FROM tenant_signing_keys WHERE kid = 'rsa-now'`).Scan(&nowDated))
	assert.True(t, oldDated, "a key demoted before the column existed is dated at the migration")
	assert.False(t, nowDated, "a key that signs has no demotion date")
}

// Migration 00037 makes created_at a timestamp with a zone and adds the staging column. The keys that exist keep their
// creation moment, and none of them is staged: a key that signs stays what it was.
func TestIntegration_Migration00037KeepsExistingKeysAsTheyWere(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 36))

	_, err := pool.Exec(ctx, `INSERT INTO tenants (name, domain_name) VALUES ('T', 'keys.example.com')`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO tenant_signing_keys (tenant_id, kid, algorithm, encrypted_private_key, public_jwk_json, nonce, is_active_signing, created_at)
		SELECT id, 'rsa-old', 'RS256', '\x00', '{}', '\x00', TRUE, TIMESTAMP '2026-01-02 03:04:05' FROM tenants WHERE domain_name = 'keys.example.com'`)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	var signing bool
	var staged *time.Time
	var created time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT is_active_signing, activates_at, created_at FROM tenant_signing_keys WHERE kid = 'rsa-old'`).Scan(&signing, &staged, &created))
	assert.True(t, signing, "the key still signs")
	assert.Nil(t, staged, "and is not a staged key")
	assert.Equal(t, 2026, created.Year(), "it keeps its creation date")

	// the staged-key index allows one staged key per algorithm and tenant, and nothing else
	_, err = pool.Exec(ctx, `INSERT INTO tenant_signing_keys (tenant_id, kid, algorithm, encrypted_private_key, public_jwk_json, nonce, is_active_signing, activates_at)
		SELECT id, 'rsa-next-1', 'RS256', '\x00', '{}', '\x00', FALSE, NOW() FROM tenants WHERE domain_name = 'keys.example.com'`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO tenant_signing_keys (tenant_id, kid, algorithm, encrypted_private_key, public_jwk_json, nonce, is_active_signing, activates_at)
		SELECT id, 'rsa-next-2', 'RS256', '\x00', '{}', '\x00', FALSE, NOW() FROM tenants WHERE domain_name = 'keys.example.com'`)
	assert.Error(t, err, "a second staged key of the algorithm is refused by the database")
}

// Migration 00039 adds require_pkce. The profiles that exist were made before PKCE was required, so switching it on for
// them would stop clients that work today: they keep it off, and the server warns about the public ones. The profiles the
// server makes itself are the exception (the console already sends PKCE), and every profile made from now on has it on.
func TestIntegration_Migration00039LeavesExistingClientsAloneAndRequiresPKCEFromNowOn(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 28))
	seedLegacyInstallation(t, ctx, pool)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	required := func(profile string) bool {
		var on bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT require_pkce FROM application_profiles WHERE profile_name = $1`, profile).Scan(&on))
		return on
	}
	assert.True(t, required("sprezz_admin_ui_profile"), "the console profile is a public client that already sends PKCE")
	var customers, withPKCE int
	require.NoError(t, pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE require_pkce) FROM application_profiles WHERE NOT is_system`).Scan(&customers, &withPKCE))
	require.Positive(t, customers, "the fixture has customer profiles")
	assert.Zero(t, withPKCE, "existing customer profiles keep working as they were")

	// a profile made from now on, with nothing said about PKCE, requires it
	_, err := pool.Exec(ctx, `INSERT INTO application_profiles (tenant_id, profile_name, grant_types, response_types, access_token_lifetime, refresh_token_lifetime, id_token_lifetime)
		SELECT id, 'brand-new', '{authorization_code}', '{code}', INTERVAL '15 minutes', INTERVAL '1 day', INTERVAL '15 minutes' FROM tenants WHERE domain_name = 'customer.example.com'`)
	require.NoError(t, err)
	assert.True(t, required("brand-new"), "the default for a new profile is on")
}

// Migration 00040 makes a client ID unique inside its tenant instead of across all of them. The applications that exist
// stay as they are; what changes is that a second tenant can now use an ID the first one has, while a tenant still cannot
// use one of its own twice. Going back is possible only while no two tenants share an ID.
func TestIntegration_Migration00040MakesAClientIDUniquePerTenant(t *testing.T) {
	url := integrationURL(t)
	ctx := context.Background()
	pool, cleanup := newSchemaPool(t, ctx, url)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	goose.SetBaseFS(embedMigrations)
	require.NoError(t, goose.SetDialect("postgres"))
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 39))
	seedLegacyInstallation(t, ctx, pool)
	insertClient := func(domain, profile, group, clientID string) error {
		_, err := pool.Exec(ctx, `INSERT INTO applications (tenant_id, profile_id, group_id, application_name, client_id)
			SELECT t.id, p.id, g.id, 'x', $4 FROM tenants t
			JOIN application_profiles p ON p.tenant_id = t.id AND p.profile_name = $2
			JOIN application_groups g ON g.tenant_id = t.id AND g.group_name = $3
			WHERE t.domain_name = $1`, domain, profile, group, clientID)
		return err
	}
	assert.Error(t, insertClient("customer.example.com", "customer-profile", "customer-group", "admin_ui"), "before: another tenant cannot take an ID")

	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 40))

	var kept int
	require.NoError(t, pool.QueryRow(ctx, `SELECT COUNT(*) FROM applications`).Scan(&kept))
	assert.Equal(t, 2, kept, "the applications that existed are all still there")
	assert.NoError(t, insertClient("customer.example.com", "customer-profile", "customer-group", "admin_ui"), "after: another tenant can use the same ID")
	assert.Error(t, insertClient("customer.example.com", "customer-profile", "customer-group", "admin_ui"), "but a tenant cannot use one twice")
	var indexes int
	require.NoError(t, pool.QueryRow(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'applications' AND indexdef LIKE '%(tenant_id, client_id)%'`).Scan(&indexes))
	assert.Equal(t, 1, indexes, "one index serves the pair")

	err := goose.DownToContext(ctx, db, "migrations", 39)
	assert.Error(t, err, "going back is refused while two tenants share an ID")
}

// generatedQueries are the SQL texts sqlc wrote into the db package: every constant of the form "-- name: X :kind ...".
// sqlc checks a query against the schema it reads, but it does not catch everything (a name that no FROM clause brings in,
// a join of two columns of different types), and the first time such a query runs is when a user meets the error. Asking
// Postgres to analyse each one against the migrated schema finds them all at once.
func generatedQueries(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("db/*.sql.go")
	require.NoError(t, err)
	require.NotEmpty(t, files, "the generated queries are where the test expects them")

	queries := map[string]string{}
	for _, file := range files {
		src, err := os.ReadFile(file)
		require.NoError(t, err)
		parsed, err := parser.ParseFile(token.NewFileSet(), file, src, 0)
		require.NoError(t, err)
		for _, decl := range parsed.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for i, name := range value.Names {
					lit, ok := value.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					sql, err := strconv.Unquote(lit.Value)
					require.NoError(t, err)
					if strings.HasPrefix(strings.TrimSpace(sql), "-- name:") {
						queries[name.Name] = sql
					}
				}
			}
		}
	}
	return queries
}

func TestIntegration_EveryGeneratedQueryIsValidAgainstTheMigratedSchema(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	queries := generatedQueries(t)
	require.Greater(t, len(queries), 100, "the test found the queries")

	conn, err := s.pool.Acquire(ctx)
	require.NoError(t, err)
	defer conn.Release()

	names := make([]string, 0, len(queries))
	for name := range queries {
		names = append(names, name)
	}
	sort.Strings(names)
	var broken []string
	for _, name := range names {
		_, err := conn.Conn().Prepare(ctx, "q_"+name, queries[name])
		if err == nil {
			continue
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P18" {
			continue // a parameter whose type only the caller's value fixes: nothing to say about the query
		}
		broken = append(broken, name+": "+err.Error())
	}
	assert.Empty(t, broken, "queries that Postgres refuses to analyse")
}
