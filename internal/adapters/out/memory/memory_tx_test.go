package memory

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The services use InTransaction to make a write and a delivery one step: when the delivery fails the write has to be
// gone. The memory adapter stands in for Postgres in their tests, so it has to roll back as the database does, and
// integration_tx_test.go asks the same of Postgres.

var errBoom = errors.New("boom")

// inTx runs fn in a transaction, with the store it is given as the type the tests use.
func inTx(t *testing.T, s *Storage, fn func(tx *Storage) error) error {
	t.Helper()
	return s.InTransaction(context.Background(), func(txRepo port.Storage) error {
		tx, ok := txRepo.(*Storage)
		require.True(t, ok, "the transaction hands out a store of the same kind")
		return fn(tx)
	})
}

func (w userWorld) usernameOf(t *testing.T, id uuid.UUID) (string, error) {
	t.Helper()
	got, err := w.s.GetUserProfileByID(context.Background(), w.tenant, w.partition, id)
	if err != nil {
		return "", err
	}
	return got.PreferredUsername, nil
}

func TestInTransaction_ACommitKeepsEveryKindOfChange(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice, bob := w.user(t, w.tenant, "alice"), w.user(t, w.tenant, "bob")
	renamed := alice
	renamed.PreferredUsername = "alicia"
	newcomer := model.UserProfile{ID: uuid.New(), TenantID: w.tenant, PartitionID: w.partition, PreferredUsername: "carol", Email: "carol@example.com"}

	err := inTx(t, w.s, func(tx *Storage) error {
		require.NoError(t, tx.UpdateUserProfile(ctx, w.tenant, w.partition, renamed), "a row changed")
		require.NoError(t, tx.SaveUserProfile(ctx, w.tenant, w.partition, newcomer), "a row added")
		require.NoError(t, tx.DeleteUserProfile(ctx, w.tenant, w.partition, bob.ID), "a row removed")
		return nil
	})

	require.NoError(t, err)
	name, err := w.usernameOf(t, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alicia", name)
	_, err = w.usernameOf(t, newcomer.ID)
	assert.NoError(t, err)
	_, err = w.usernameOf(t, bob.ID)
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound)
}

func TestInTransaction_AFailureLeavesNoTrace(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice, bob := w.user(t, w.tenant, "alice"), w.user(t, w.tenant, "bob")
	renamed := alice
	renamed.PreferredUsername, renamed.Blocked = "changed-in-the-transaction", true
	ghost := model.UserProfile{ID: uuid.New(), TenantID: w.tenant, PartitionID: w.partition, PreferredUsername: "ghost", Email: "ghost@example.com"}

	err := inTx(t, w.s, func(tx *Storage) error {
		require.NoError(t, tx.UpdateUserProfile(ctx, w.tenant, w.partition, renamed))
		require.NoError(t, tx.SaveUserProfile(ctx, w.tenant, w.partition, ghost))
		require.NoError(t, tx.DeleteUserProfile(ctx, w.tenant, w.partition, bob.ID))
		return errBoom
	})

	require.ErrorIs(t, err, errBoom, "the caller gets the error of the transaction")
	assert.ErrorContains(t, err, "rollback")
	got, err := w.s.GetUserProfileByID(ctx, w.tenant, w.partition, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alice", got.PreferredUsername, "a row changed in place is back as it was")
	assert.False(t, got.Blocked)
	_, err = w.usernameOf(t, ghost.ID)
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound, "a row added is gone")
	_, err = w.usernameOf(t, bob.ID)
	assert.NoError(t, err, "a row removed is back")
}

func TestInTransaction_APanicLeavesNoTraceEither(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	renamed := alice
	renamed.PreferredUsername = "changed-in-the-transaction"

	assert.Panics(t, func() {
		_ = inTx(t, w.s, func(tx *Storage) error {
			require.NoError(t, tx.UpdateUserProfile(ctx, w.tenant, w.partition, renamed))
			panic("the delivery blew up")
		})
	})

	name, err := w.usernameOf(t, alice.ID)
	require.NoError(t, err, "and the store is not left locked: it still answers")
	assert.Equal(t, "alice", name)
}

func TestInTransaction_WhatItWritesIsInvisibleToOthersUntilItCommits(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	renamed := alice
	renamed.PreferredUsername = "alicia"

	err := inTx(t, w.s, func(tx *Storage) error {
		require.NoError(t, tx.UpdateUserProfile(ctx, w.tenant, w.partition, renamed))

		inside, err := tx.GetUserProfileByID(ctx, w.tenant, w.partition, alice.ID)
		require.NoError(t, err)
		assert.Equal(t, "alicia", inside.PreferredUsername, "the transaction sees its own write")
		outside, err := w.usernameOf(t, alice.ID)
		require.NoError(t, err)
		assert.Equal(t, "alice", outside, "and nobody else does")
		return nil
	})

	require.NoError(t, err)
	name, err := w.usernameOf(t, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alicia", name, "until it commits")
}

func TestInTransaction_ACommitKeepsWhatOthersWroteMeanwhile(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	renamed := alice
	renamed.PreferredUsername = "alicia"
	bystander := model.UserProfile{ID: uuid.New(), TenantID: w.tenant, PartitionID: w.partition, PreferredUsername: "bystander", Email: "bystander@example.com"}

	err := inTx(t, w.s, func(tx *Storage) error {
		require.NoError(t, tx.UpdateUserProfile(ctx, w.tenant, w.partition, renamed))
		require.NoError(t, w.s.SaveUserProfile(ctx, w.tenant, w.partition, bystander), "another caller writes while the transaction runs")
		return nil
	})

	require.NoError(t, err)
	_, err = w.usernameOf(t, bystander.ID)
	assert.NoError(t, err, "the commit did not wipe the row that was written meanwhile")
	name, err := w.usernameOf(t, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alicia", name)
}

func TestInTransaction_ATransactionInsideATransactionIsTheSameOne(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	renamed := alice
	renamed.PreferredUsername = "alicia"
	rename := func(tx *Storage) error { return tx.UpdateUserProfile(ctx, w.tenant, w.partition, renamed) }

	t.Run("the outer one decides: a failure outside undoes what the inner one did", func(t *testing.T) {
		err := inTx(t, w.s, func(outer *Storage) error {
			require.NoError(t, inTx(t, outer, rename), "the inner call returns without an error")
			return errBoom
		})

		require.ErrorIs(t, err, errBoom)
		name, _ := w.usernameOf(t, alice.ID)
		assert.Equal(t, "alice", name)
	})

	t.Run("a failure inside undoes the whole of it, and is passed up", func(t *testing.T) {
		err := inTx(t, w.s, func(outer *Storage) error {
			require.NoError(t, rename(outer))
			return inTx(t, outer, func(*Storage) error { return errBoom })
		})

		require.ErrorIs(t, err, errBoom)
		name, _ := w.usernameOf(t, alice.ID)
		assert.Equal(t, "alice", name)
	})

	t.Run("and when nothing fails it commits", func(t *testing.T) {
		require.NoError(t, inTx(t, w.s, func(outer *Storage) error {
			return inTx(t, outer, rename)
		}))

		name, _ := w.usernameOf(t, alice.ID)
		assert.Equal(t, "alicia", name)
	})
}

// The values of a transaction share nothing with the store it was copied from: a value that holds a slice or a map, such
// as the signing keys of a tenant or the providers of a partition, is where a copy that is too shallow would leak.
func TestInTransaction_AnythingItChangesInPlaceIsUndoneToo(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.InsertSigningKeys(ctx, w.tenant, []model.SigningKey{signingKey("rsa-1", "RS256")}))
	require.NoError(t, w.s.InsertTenantDEK(ctx, w.tenant, []byte("wrapped-1"), []byte("n1")))
	require.NoError(t, w.s.CreateIdentityProvider(ctx, w.tenant, provider(w.tenant, "corp", model.OpenIDConnectIDPType, w.partition)))
	require.NoError(t, w.s.SavePasswordCredential(ctx, model.PasswordCredential{UserProfileID: uuid.New(), IdentityProviderID: w.local, Argon2Hash: "hash"}))

	err := inTx(t, w.s, func(tx *Storage) error {
		require.NoError(t, tx.InsertSigningKeys(ctx, w.tenant, []model.SigningKey{signingKey("ec-1", "ES256")}), "a list that grows")
		require.NoError(t, tx.RewrapTenantDEK(ctx, w.tenant, []byte("n1"), []byte("wrapped-2"), []byte("n2")), "a byte slice replaced")
		require.NoError(t, tx.CreateIdentityProvider(ctx, w.tenant, provider(w.tenant, "second", model.OpenIDConnectIDPType, w.partition)), "a map inside a map that grows")
		_, err := tx.RetireDemotedSigningKeys(ctx, w.tenant)
		require.NoError(t, err)
		return errBoom
	})

	require.ErrorIs(t, err, errBoom)
	keys, err := w.s.GetSigningKeysForRekey(ctx, w.tenant)
	require.NoError(t, err)
	assert.Len(t, keys, 1, "the list of keys is as it was")
	wrapped, nonce, err := w.s.GetTenantDEK(ctx, w.tenant)
	require.NoError(t, err)
	assert.Equal(t, []byte("wrapped-1"), wrapped)
	assert.Equal(t, []byte("n1"), nonce)
	providers, err := w.s.GetIdentityProviders(ctx, w.tenant)
	require.NoError(t, err)
	assert.Len(t, providers, 1, "and so are the providers")
}

func TestInTransaction_TransactionsAtTheSameMomentDoNotLoseEachOthersRows(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	const writers = 12

	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("user-%02d", i)
			assert.NoError(t, inTx(t, w.s, func(tx *Storage) error {
				return tx.SaveUserProfile(ctx, w.tenant, w.partition, model.UserProfile{ID: uuid.New(), TenantID: w.tenant, PartitionID: w.partition, PreferredUsername: name, Email: name + "@example.com"})
			}))
		}()
	}
	wg.Wait()

	all, err := w.s.GetUserProfilesByTenant(ctx, w.tenant, w.partition)
	require.NoError(t, err)
	assert.Len(t, all, writers, "every transaction's row is there: a commit applies its own changes and not a stale copy of the store")
}
