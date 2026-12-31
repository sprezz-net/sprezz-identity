package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The role split of docs/audit_roles.sql, tried for real: a server role that can only add to the trail and read it, and an
// owner role that makes and drops partitions. It needs a database user that may create roles, so it is skipped without one.
func TestIntegration_TheServerRoleCanAddToTheTrailAndNotChangeOrDropIt(t *testing.T) {
	ctx := context.Background()
	url := integrationURL(t)
	owner, cleanup := newSchemaPool(t, ctx, url)
	t.Cleanup(cleanup)
	require.NoError(t, RunDatabaseMigrations(ctx, owner))
	ownerStorage := NewPostgresStorage(owner, "unittest")
	tenant := seedTenant(t, ownerStorage, "roles.audit.example.com", false)

	role := "srv_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	admin, err := pgxpool.New(ctx, url)
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, `CREATE ROLE `+role+` LOGIN PASSWORD 'srv'`); err != nil {
		t.Skipf("the database user may not create roles: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP OWNED BY `+role)
		_, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+role)
	})
	schema := currentSchema(t, owner)
	for _, grant := range []string{
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role,
		`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ` + schema + ` TO ` + role,
	} {
		_, err := owner.Exec(ctx, grant)
		require.NoError(t, err, grant)
	}
	// what docs/audit_roles.sql does after the migrations
	closeTrail(t, owner, schema, role)

	server := poolAs(t, ctx, url, schema, role, "srv")
	serverStorage := NewPostgresStorage(server, "unittest")

	require.NoError(t, serverStorage.AppendAuditEvent(ctx, auditEventFor(tenant, model.AccountLockedEvent, time.Now().UTC())), "it adds")
	got, err := serverStorage.ListAuditEvents(ctx, port.AuditQuery{TenantID: tenant.id})
	require.NoError(t, err, "and reads")
	assert.Len(t, got, 1)

	for _, statement := range []string{`UPDATE audit_event_log SET outcome = 'x'`, `DELETE FROM audit_event_log`, `TRUNCATE audit_event_log`,
		`DELETE FROM audit_event_log_standard`, `DROP TABLE audit_event_log_standard`,
		`SELECT audit_event_log_ensure_partition('standard', now() + interval '9 month')`} {
		_, err := server.Exec(ctx, statement)
		assert.Error(t, err, "the server role is refused: %s", statement)
	}

	exposures, err := serverStorage.AuditTrailExposures(ctx)
	require.NoError(t, err)
	assert.Empty(t, exposures, "and the startup check agrees that the trail is protected")

	_, err = NewAuditMaintenance(owner).MaintainAuditPartitions(ctx, planAt(time.Now().UTC(), 400*24*time.Hour, 90*24*time.Hour))
	assert.NoError(t, err, "while the owner role maintains it")
}

func currentSchema(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var schema string
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT current_schema()`).Scan(&schema))
	return schema
}

// closeTrail is close_audit_trail of docs/audit_roles.sql, for the schema of the test.
func closeTrail(t *testing.T, owner *pgxpool.Pool, schema, role string) {
	t.Helper()
	_, err := owner.Exec(context.Background(), `
		DO $$ DECLARE t record; BEGIN
			FOR t IN SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			         WHERE n.nspname = '`+schema+`' AND c.relname LIKE 'audit\_event\_log%' AND c.relkind IN ('r', 'p')
			LOOP EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %I.%I FROM %I', '`+schema+`', t.relname, '`+role+`'); END LOOP;
		END $$`)
	require.NoError(t, err)
}

func poolAs(t *testing.T, ctx context.Context, url, schema, role, password string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(url)
	require.NoError(t, err)
	cfg.ConnConfig.User, cfg.ConnConfig.Password = role, password
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}
