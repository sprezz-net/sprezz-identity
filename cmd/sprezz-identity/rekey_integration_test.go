package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/clock"
	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/adapters/out/postgres"
	"sprezz-identity/internal/config"
	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rekey command against a real database, the way an operator runs it: the configuration of the server, no server.
// It works in a schema of its own that the command reaches through the search_path of its DSN, so it needs
// SPREZZ_TEST_DATABASE_URL like the other integration tests and is skipped without it.

const (
	oldMasterKey = "hex:00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"
	newMasterKey = "hex:6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386"
	thirdKey     = "hex:0f1e2d3c4b5a69788796a5b4c3d2e1f000112233445566778899aabbccddeeff"
	rekeyHost    = "rekey.example.com"
)

type rekeyDB struct {
	url     string // the DSN of the command, pointing at the schema
	storage *postgres.PostgresStorage
	tenant  uuid.UUID
}

// newRekeyDB makes a schema, migrates it and gives it a tenant whose keys a node with the old master key made.
func newRekeyDB(t *testing.T) *rekeyDB {
	t.Helper()
	base := os.Getenv("SPREZZ_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("SPREZZ_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	schema := "cmd_" + uuid.NewString()[:8]

	admin, err := pgxpool.New(ctx, base)
	require.NoError(t, err)
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})

	u, err := url.Parse(base)
	require.NoError(t, err)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	poolCfg, err := pgxpool.ParseConfig(u.String())
	require.NoError(t, err)
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	require.NoError(t, postgres.RunDatabaseMigrations(ctx, pool))

	db := &rekeyDB{url: u.String(), storage: postgres.NewPostgresStorage(pool, "unittest"), tenant: uuid.New()}
	require.NoError(t, db.storage.CreateTenant(ctx, model.Tenant{
		ID: db.tenant, Name: rekeyHost, Domain: rekeyHost, Scheme: "https", IsActive: true, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}},
	}))

	// The keys of the tenant, made by a node that runs the old master key.
	node, err := crypto.NewJWTSigner(db.storage, clock.NewSystemClock(), http.DefaultClient, oldMasterKey, "admin.example.com", "unittest")
	require.NoError(t, err)
	_, err = node.JWKSForTenant(ctx, rekeyHost, "https")
	require.NoError(t, err)
	return db
}

// config is what the command reads: the DSN, the master key and the one it replaces.
func (db *rekeyDB) config(key, previous string) *config.Config {
	cfg := &config.Config{AppEnv: "unittest", DatabaseURL: db.url, MasterKey: key, MasterKeyPrevious: previous}
	cfg.IdentityServer.AdminTenantDomain = "admin.example.com"
	cfg.IdentityServer.KeyLeadTime = 15 * time.Minute
	return cfg
}

func (db *rekeyDB) nonce(t *testing.T) []byte {
	t.Helper()
	_, nonce, err := db.storage.GetTenantDEK(context.Background(), db.tenant)
	require.NoError(t, err)
	return nonce
}

func (db *rekeyDB) keyCount(t *testing.T) int {
	t.Helper()
	keys, err := db.storage.GetSigningKeysForRekey(context.Background(), db.tenant)
	require.NoError(t, err)
	return len(keys)
}

func run(t *testing.T, cfg *config.Config, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runRekey(args, cfg, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestIntegration_RekeyDryRunSaysWhatItWouldDoAndWritesNothing(t *testing.T) {
	db := newRekeyDB(t)
	before := db.nonce(t)

	code, stdout, stderr := run(t, db.config(newMasterKey, oldMasterKey))

	assert.Equal(t, exitOK, code, stderr)
	assert.Contains(t, stdout, "dry run, nothing was written")
	assert.Contains(t, stdout, rekeyHost)
	assert.Contains(t, stdout, "would wrap the data encryption key with the master key")
	assert.Equal(t, before, db.nonce(t), "the wrapped key is as it was")
}

func TestIntegration_RekeyApplyWrapsTheKeyWithTheNewMasterKeyAndTheOldOneCanGo(t *testing.T) {
	db := newRekeyDB(t)
	before := db.nonce(t)

	code, stdout, stderr := run(t, db.config(newMasterKey, oldMasterKey), "-apply")

	assert.Equal(t, exitOK, code, stderr)
	assert.Contains(t, stdout, "rekey: applied")
	assert.Contains(t, stdout, "1 tenant(s), 1 changed, 0 failed")
	assert.Contains(t, stdout, "remove SPREZZ_MASTER_KEY_PREVIOUS", "every key is wrapped with the new one: the operator is told")
	assert.NotEqual(t, before, db.nonce(t), "the key is wrapped again")

	code, stdout, stderr = run(t, db.config(newMasterKey, ""), "-apply")
	assert.Equal(t, exitOK, code, "the new master key alone opens it now: "+stderr)
	assert.Contains(t, stdout, "nothing to do")
	assert.Contains(t, stdout, "1 tenant(s), 0 changed, 0 failed")
}

func TestIntegration_RekeyWithAKeyThatOpensNothingFailsTheTenantAndChangesNothing(t *testing.T) {
	db := newRekeyDB(t)
	before := db.nonce(t)

	code, stdout, stderr := run(t, db.config(newMasterKey, thirdKey), "-apply")

	assert.Equal(t, exitFailed, code, "the old key is neither of the two the command was given")
	assert.Contains(t, stdout, "FAILED")
	assert.Contains(t, stderr, "1 tenant(s) failed")
	assert.NotContains(t, stdout, "remove SPREZZ_MASTER_KEY_PREVIOUS", "and it does not say the old key can go")
	assert.Equal(t, before, db.nonce(t))
}

func TestIntegration_RekeyRotatesTheDataEncryptionKeyAndStagesNewSigningKeys(t *testing.T) {
	db := newRekeyDB(t)
	before, keysBefore := db.nonce(t), db.keyCount(t)
	// A key ID carries the time its keys were made at, to the second (the system clock truncates), and a tenant has one
	// row per key ID: keys staged in the second the first ones were made in would be refused. An operator never runs the
	// command that fast; the test does, so it waits (prio.md, "Key IDs repeat within a second").
	time.Sleep(1100 * time.Millisecond)

	code, stdout, stderr := run(t, db.config(oldMasterKey, ""), "-apply", "-rotate-deks", "-rotate-signing-keys")

	assert.Equal(t, exitOK, code, stderr)
	assert.Contains(t, stdout, "replaced the data encryption key")
	assert.Contains(t, stdout, "staged")
	assert.NotEqual(t, before, db.nonce(t), "a new data encryption key")
	assert.Greater(t, db.keyCount(t), keysBefore, "and the next signing keys are staged")
}

func TestIntegration_RekeyOfOneTenantByDomain(t *testing.T) {
	db := newRekeyDB(t)
	before := db.nonce(t)

	code, stdout, _ := run(t, db.config(newMasterKey, oldMasterKey), "-apply", "-tenant", "other.example.com")

	assert.Equal(t, exitFailed, code, "a tenant that is not there is reported, not skipped silently")
	assert.NotContains(t, stdout, "remove SPREZZ_MASTER_KEY_PREVIOUS")
	assert.Equal(t, before, db.nonce(t), "the other tenants are untouched")
}

func TestIntegration_RekeyCannotRunWithoutADatabaseOrWithAMasterKeyThatIsNotOne(t *testing.T) {
	db := newRekeyDB(t)

	t.Run("an unreachable database", func(t *testing.T) {
		cfg := db.config(newMasterKey, "")
		cfg.DatabaseURL = "postgres://it:it@127.0.0.1:1/none?sslmode=disable"

		code, stdout, stderr := run(t, cfg)

		assert.Equal(t, exitFailed, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "rekey:")
	})
	t.Run("a DSN that cannot be read", func(t *testing.T) {
		cfg := db.config(newMasterKey, "")
		cfg.DatabaseURL = "postgres://it:it@localhost:notaport/none"

		code, _, stderr := run(t, cfg)

		assert.Equal(t, exitFailed, code)
		assert.Contains(t, stderr, "parse the postgres configuration")
	})
	t.Run("a master key that is not one", func(t *testing.T) {
		code, stdout, stderr := run(t, db.config("not-a-key", ""))

		assert.Equal(t, exitFailed, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "rekey:")
		assert.NotContains(t, stderr, "not-a-key", "a key is never printed")
	})
	t.Run("flags it does not know", func(t *testing.T) {
		code, _, _ := run(t, db.config(newMasterKey, ""), "-apply-now")

		assert.Equal(t, exitUsageErr, code)
	})
}

func TestRunCommand_OnlyRekeyIsACommand(t *testing.T) {
	cfg := &config.Config{}

	assert.Equal(t, exitUsageErr, runCommand([]string{"migrate"}, cfg))
	assert.Equal(t, exitUsageErr, runCommand([]string{"rekey", "-h"}, cfg), "help is not a failure of the command, but it is not a run either")
}
