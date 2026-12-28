package postgres

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A statement that goes to the pool from inside InTransaction runs on another connection: it cannot see what the
// transaction wrote, and what it writes stays when the transaction rolls back. These tests run every method that used
// to do that inside a transaction that fails, and ask that nothing is left behind (the writes) or that the transaction
// sees its own rows (the reads).

// rolledBack runs fn on the storage of a transaction that then fails, as a delivery that fails does.
func rolledBack(t *testing.T, s *PostgresStorage, fn func(tx *PostgresStorage)) {
	t.Helper()
	err := s.InTransaction(context.Background(), func(repo port.Storage) error {
		tx, ok := repo.(*PostgresStorage)
		require.True(t, ok)
		fn(tx)
		return errDeliveryFailed
	})
	require.ErrorIs(t, err, errDeliveryFailed)
}

func TestIntegration_TheApplicationWritesOfARolledBackTransactionLeaveNothing(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	app := w.appA("inside")
	require.NoError(t, w.s.CreateApplication(ctx, w.a.id, app))

	t.Run("UpdateApplicationGroup", func(t *testing.T) {
		before, err := w.s.GetApplicationGroupByID(ctx, w.a.id, w.groupA)
		require.NoError(t, err)
		changed := *before
		changed.GroupName, changed.AllowedIDPIDs, changed.DefaultIDPID = "renamed", []uuid.UUID{w.a.ssoIDP}, nil

		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.UpdateApplicationGroup(ctx, w.a.id, changed))
			inside, err := tx.GetApplicationGroupByID(ctx, w.a.id, w.groupA)
			require.NoError(t, err)
			assert.Equal(t, "renamed", inside.GroupName, "the transaction sees its own update")
			assert.Equal(t, []uuid.UUID{w.a.ssoIDP}, inside.AllowedIDPIDs, "and the bindings it wrote")
		})

		after, err := w.s.GetApplicationGroupByID(ctx, w.a.id, w.groupA)
		require.NoError(t, err)
		assert.Equal(t, before.GroupName, after.GroupName)
		assert.Equal(t, before.AllowedIDPIDs, after.AllowedIDPIDs, "the bindings are as they were")
		assert.Equal(t, before.DefaultIDPID, after.DefaultIDPID)
	})

	t.Run("DeleteApplicationGroupWithApplications", func(t *testing.T) {
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.DeleteApplicationGroupWithApplications(ctx, w.a.id, groupAName))
			_, err := tx.GetApplicationGroupByID(ctx, w.a.id, w.groupA)
			assert.ErrorIs(t, err, port.ErrGroupNotFound, "the transaction sees the group gone")
		})

		_, err := w.s.GetApplicationGroupByID(ctx, w.a.id, w.groupA)
		assert.NoError(t, err, "the group is back")
		_, _, _, err = w.s.GetApplicationByClientID(ctx, w.a.id, "inside")
		assert.NoError(t, err, "and so is its application")
	})

	t.Run("DeleteIdentityProvider", func(t *testing.T) {
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.DeleteIdentityProvider(ctx, w.a.id, w.a.ssoIDP))
		})

		_, err := w.s.GetIdentityProviderByUUID(ctx, w.a.id, w.a.ssoIDP)
		assert.NoError(t, err)
	})

	t.Run("DeleteTenant", func(t *testing.T) {
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.DeleteTenant(ctx, w.b.id))
			_, err := tx.ResolveTenantByUUID(ctx, w.b.id)
			assert.ErrorIs(t, err, port.ErrTenantNotFound, "the transaction sees the tenant gone")
		})

		_, err := w.s.ResolveTenantByUUID(ctx, w.b.id)
		assert.NoError(t, err, "the tenant is back")
		_, err = w.s.GetApplicationGroupByID(ctx, w.b.id, w.groupB)
		assert.NoError(t, err, "with what it owns")
	})

	t.Run("SavePasswordCredential", func(t *testing.T) {
		alice := seedUser(t, w.s, w.a, "alice")
		cred := model.PasswordCredential{UserProfileID: alice.ID, IdentityProviderID: w.a.localIDP, Argon2Hash: "hash"}

		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.SavePasswordCredential(ctx, cred))
			inside, err := tx.GetPasswordCredential(ctx, alice.ID, w.a.localIDP)
			require.NoError(t, err, "the transaction reads its own password")
			assert.Equal(t, "hash", inside.Argon2Hash)
		})

		_, err := w.s.GetPasswordCredential(ctx, alice.ID, w.a.localIDP)
		assert.ErrorIs(t, err, port.ErrPasswordCredentialNotFound, "and nobody else does")
	})

	t.Run("PurgeTenantSessionsAndTokens", func(t *testing.T) {
		bob := seedUser(t, w.s, w.a, "bob")
		now := time.Now().UTC().Truncate(time.Second)
		require.NoError(t, w.s.SaveSSOSession(ctx, newTestSSOSession(w.a, bob.ID, now), hashOf("bob-secret")))

		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.PurgeTenantSessionsAndTokens(ctx, w.a.id))
			_, err := tx.GetLiveSSOSession(ctx, w.a.id, hashOf("bob-secret"), now)
			assert.ErrorIs(t, err, port.ErrSessionNotFound, "the transaction sees the session ended")
		})

		_, err := w.s.GetLiveSSOSession(ctx, w.a.id, hashOf("bob-secret"), now)
		assert.NoError(t, err, "the session is alive again")
	})
}

func TestIntegration_TheKeyWritesOfARolledBackTransactionLeaveNothing(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()

	t.Run("InsertSigningKeys", func(t *testing.T) {
		tn := seedTenant(t, s, "insert.scope.example.com", false)

		rolledBack(t, s, func(tx *PostgresStorage) {
			require.NoError(t, tx.InsertSigningKeys(ctx, tn.id, []model.SigningKey{sealedKey("rsa-1", "RS256"), sealedKey("ec-1", "ES256")}))
			keys, err := tx.GetActiveSigningKeys(ctx, tn.id)
			require.NoError(t, err)
			assert.Len(t, keys, 2, "the transaction sees its own keys")
		})

		assert.Empty(t, activeKids(t, s, tn), "and the tenant has none: another node would store its own")
	})

	t.Run("StageSigningKeys", func(t *testing.T) {
		tn := rekeyTenant(t, s, "stage.scope.example.com")

		rolledBack(t, s, func(tx *PostgresStorage) {
			require.NoError(t, tx.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-next", "RS256", time.Now().Add(time.Hour))}))
		})

		assert.Len(t, storedKeys(t, s, tn), 2, "the staged key is not there")
	})

	t.Run("ActivateSigningKeys", func(t *testing.T) {
		tn := rekeyTenant(t, s, "activate.scope.example.com")
		now := time.Now()
		require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-next", "RS256", now)}))

		rolledBack(t, s, func(tx *PostgresStorage) {
			promoted, err := tx.ActivateSigningKeys(ctx, now.Add(time.Second))
			require.NoError(t, err)
			assert.EqualValues(t, 1, promoted)
		})

		assert.ElementsMatch(t, []string{"rsa-1", "ec-1"}, activeKids(t, s, tn), "the keys that signed still sign")
	})

	t.Run("ReplaceTenantDEK", func(t *testing.T) {
		tn := rekeyTenant(t, s, "dek.scope.example.com")

		rolledBack(t, s, func(tx *PostgresStorage) {
			require.NoError(t, tx.ReplaceTenantDEK(ctx, tn.id, []byte("n1"), []byte("wrapped-2"), []byte("n2"), resealedOf("rsa-1", "ec-1")))
		})

		_, nonce, err := s.GetTenantDEK(ctx, tn.id)
		require.NoError(t, err)
		assert.Equal(t, []byte("n1"), nonce, "the data encryption key is the old one")
		assert.Equal(t, []byte("sealed-rsa-1"), storedKeys(t, s, tn)["rsa-1"].RawEncryptedPrivateKey, "and so are the keys sealed with it")
	})

	t.Run("ReplaceStagedSigningKeys", func(t *testing.T) {
		tn := rekeyTenant(t, s, "replace.staged.scope.example.com")
		require.NoError(t, s.StageSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-staged", "RS256", time.Now().Add(time.Hour))}))

		rolledBack(t, s, func(tx *PostgresStorage) {
			require.NoError(t, tx.ReplaceStagedSigningKeys(ctx, tn.id, []model.SigningKey{stagedAt("rsa-other", "RS256", time.Now().Add(time.Hour))}))
		})

		keys := storedKeys(t, s, tn)
		assert.Contains(t, keys, "rsa-staged", "the staged key that was discarded is back")
		assert.NotContains(t, keys, "rsa-other", "and the one that replaced it is not there")
	})
}

func TestIntegration_ATransactionReadsWhatItWroteBeforeItCommits(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()

	t.Run("profiles", func(t *testing.T) {
		profile := testProfileRow(w.a.id, "in-tx-profile", false)
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.CreateApplicationProfile(ctx, w.a.id, profile))

			list, err := tx.GetApplicationProfiles(ctx, w.a.id)
			require.NoError(t, err)
			names := make([]string, 0, len(list))
			for _, p := range list {
				names = append(names, p.ProfileName)
			}
			assert.Contains(t, names, "in-tx-profile")
			one, err := tx.GetApplicationProfileByID(ctx, w.a.id, profile.ID)
			require.NoError(t, err)
			assert.Equal(t, "in-tx-profile", one.ProfileName)
		})
		_, err := w.s.GetApplicationProfileByID(ctx, w.a.id, profile.ID)
		assert.ErrorIs(t, err, port.ErrProfileNotFound)
	})

	t.Run("groups with the providers they allow", func(t *testing.T) {
		group := testGroupRow(w.a.id, "in-tx-group", false, w.a.localIDP, w.a.ssoIDP)
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.CreateApplicationGroup(ctx, w.a.id, group))

			list, err := tx.GetApplicationGroups(ctx, w.a.id)
			require.NoError(t, err, "a second statement while the rows of the first are read is what a transaction cannot do")
			byName := map[string]model.ApplicationGroup{}
			for _, g := range list {
				byName[g.GroupName] = g
			}
			require.Contains(t, byName, "in-tx-group")
			assert.ElementsMatch(t, []uuid.UUID{w.a.localIDP, w.a.ssoIDP}, byName["in-tx-group"].AllowedIDPIDs)
			assert.Equal(t, []uuid.UUID{w.a.localIDP}, byName[groupAName].AllowedIDPIDs, "each group has its own")

			one, err := tx.GetApplicationGroupByID(ctx, w.a.id, group.ID)
			require.NoError(t, err)
			assert.ElementsMatch(t, []uuid.UUID{w.a.localIDP, w.a.ssoIDP}, one.AllowedIDPIDs)
		})
		_, err := w.s.GetApplicationGroupByID(ctx, w.a.id, group.ID)
		assert.ErrorIs(t, err, port.ErrGroupNotFound)
	})

	t.Run("tenants", func(t *testing.T) {
		tenant := model.Tenant{
			ID: uuid.New(), Name: "In Tx", Domain: "in-tx.scope.example.com", IsActive: true, CreatedAt: time.Now(),
			Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}},
		}
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.CreateTenant(ctx, tenant))
			all, err := tx.GetAllTenants(ctx)
			require.NoError(t, err)
			domains := make([]string, 0, len(all))
			for _, tn := range all {
				domains = append(domains, tn.Domain)
			}
			assert.Contains(t, domains, "in-tx.scope.example.com")
		})
		all, err := w.s.GetAllTenants(ctx)
		require.NoError(t, err)
		for _, tn := range all {
			assert.NotEqual(t, "in-tx.scope.example.com", tn.Domain)
		}
	})

	t.Run("identities of a user", func(t *testing.T) {
		carol := seedUser(t, w.s, w.a, "carol")
		identity := model.UserIdentity{ID: uuid.New(), UserProfileID: carol.ID, IdentityProviderID: w.a.ssoIDP, ExternalIdentityID: "carol-upstream", LoginCount: 1, CoupledAt: time.Now()}
		rolledBack(t, w.s, func(tx *PostgresStorage) {
			require.NoError(t, tx.UpsertUserIdentity(ctx, w.a.id, w.a.partition, identity))
			links, err := tx.GetUserIdentities(ctx, carol.ID)
			require.NoError(t, err)
			require.Len(t, links, 1)
			assert.Equal(t, "carol-upstream", links[0].ExternalIdentityID)
		})
		links, err := w.s.GetUserIdentities(ctx, carol.ID)
		require.NoError(t, err)
		assert.Empty(t, links)
	})
}

// Outside a transaction the same methods read what is committed, and the groups of a list each get their own providers.
func TestIntegration_EveryGroupOfAListHasItsOwnProviders(t *testing.T) {
	w := newAppWorld(t)
	ctx := context.Background()
	none := testGroupRow(w.a.id, "none", false, w.a.localIDP)
	none.AllowedIDPIDs, none.DefaultIDPID = []uuid.UUID{}, nil
	both := testGroupRow(w.a.id, "both", false, w.a.localIDP, w.a.ssoIDP)
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a.id, none))
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.a.id, both))

	list, err := w.s.GetApplicationGroups(ctx, w.a.id)

	require.NoError(t, err)
	providers := map[string][]uuid.UUID{}
	for _, g := range list {
		providers[g.GroupName] = g.AllowedIDPIDs
	}
	assert.Empty(t, providers["none"], "a group that allows nobody")
	assert.ElementsMatch(t, []uuid.UUID{w.a.localIDP, w.a.ssoIDP}, providers["both"])
	assert.Equal(t, []uuid.UUID{w.a.localIDP}, providers[groupAName], "and the others keep theirs")
	_, found := providers["group-b"]
	assert.False(t, found, "nothing of another tenant")
}

// The rule the tests above prove one method at a time, for the code that will be written: only InTransaction, joinTx and
// the readiness probe use the pool. Every other statement goes through s.queries or s.db(), which follow the transaction.
func TestNoStatementOfTheStorageGoesToThePoolBehindATransaction(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	use := regexp.MustCompile(`\bs\.pool\.(\w+)`)
	allowed := map[string]bool{"Ping": true, "Begin": true}

	for _, file := range files {
		if filepath.Ext(file) != ".go" || len(file) > 8 && file[len(file)-8:] == "_test.go" {
			continue
		}
		source, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, m := range use.FindAllStringSubmatch(string(source), -1) {
			if file == "postgres.go" && allowed[m[1]] {
				continue
			}
			t.Errorf("%s: s.pool.%s goes to the pool, on a connection of its own: use s.queries, s.db() or s.joinTx", file, m[1])
		}
	}
}
