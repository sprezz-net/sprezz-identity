package postgres

import (
	"context"
	"errors"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The services use InTransaction to make a write and a delivery one step: when the delivery fails the write has to be
// gone. memory_tx_test.go asks the same of the memory adapter, which stands in for this one in their tests.

var errDeliveryFailed = errors.New("the delivery failed")

// txWorld is a tenant with a group and a profile for the applications a transaction creates.
type txWorld struct {
	s              *PostgresStorage
	tn             seededTenant
	profile, group uuid.UUID
}

func newTxWorld(t *testing.T) txWorld {
	t.Helper()
	ctx := context.Background()
	s := newIntegrationStorage(t)
	tn := seedTenant(t, s, "tx.example.com", false)
	group := testGroupRow(tn.id, "g", false, tn.localIDP)
	profile := testProfileRow(tn.id, "p", false)
	require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, group))
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))
	return txWorld{s: s, tn: tn, profile: profile.ID, group: group.ID}
}

func (w txWorld) application(clientID string) model.Application {
	return model.Application{ID: uuid.New(), TenantID: w.tn.id, ProfileID: w.profile, GroupID: w.group, ApplicationName: clientID, ClientID: clientID, IsEnabled: true}
}

func (w txWorld) exists(t *testing.T, clientID string) bool {
	t.Helper()
	_, _, _, err := w.s.GetApplicationByClientID(context.Background(), w.tn.id, clientID)
	if err == nil {
		return true
	}
	require.ErrorIs(t, err, port.ErrApplicationNotFound)
	return false
}

// inTx runs fn in a transaction as the application service does: on the storage the transaction hands out.
func (w txWorld) inTx(t *testing.T, fn func(tx port.AdminStorage) error) error {
	t.Helper()
	return w.s.InTransaction(context.Background(), func(txRepo port.Storage) error {
		tx, ok := txRepo.(port.AdminStorage)
		require.True(t, ok, "the transaction hands out the storage of the admin console too")
		return fn(tx)
	})
}

func TestIntegration_ACommittedTransactionKeepsItsWrites(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()

	err := w.inTx(t, func(tx port.AdminStorage) error {
		return tx.CreateApplication(ctx, w.tn.id, w.application("kept"))
	})

	require.NoError(t, err)
	assert.True(t, w.exists(t, "kept"))
}

func TestIntegration_AFailedTransactionLeavesNoTrace(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()
	require.NoError(t, w.s.CreateApplication(ctx, w.tn.id, w.application("shop")))
	changed := w.application("shop")
	changed.ApplicationName = "changed in the transaction"

	err := w.inTx(t, func(tx port.AdminStorage) error {
		require.NoError(t, tx.CreateApplication(ctx, w.tn.id, w.application("ghost")), "a row added")
		require.NoError(t, tx.UpdateApplication(ctx, w.tn.id, "shop", changed), "a row changed")
		require.NoError(t, tx.DeleteApplication(ctx, w.tn.id, "shop"), "and a row removed")
		return errDeliveryFailed
	})

	require.ErrorIs(t, err, errDeliveryFailed, "the caller gets the error of the delivery")
	assert.False(t, w.exists(t, "ghost"), "the application that was made is gone")
	assert.True(t, w.exists(t, "shop"), "the one that was deleted is back")
	app, _, _, err := w.s.GetApplicationByClientID(ctx, w.tn.id, "shop")
	require.NoError(t, err)
	assert.Equal(t, "shop", app.ApplicationName, "and it is as it was")
}

func TestIntegration_APanicInATransactionLeavesNoTraceEither(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()

	assert.Panics(t, func() {
		_ = w.inTx(t, func(tx port.AdminStorage) error {
			require.NoError(t, tx.CreateApplication(ctx, w.tn.id, w.application("ghost")))
			panic("the delivery blew up")
		})
	})

	assert.False(t, w.exists(t, "ghost"))
	require.NoError(t, w.s.CreateApplication(ctx, w.tn.id, w.application("after")), "and the connection went back to the pool: the database still answers")
}

func TestIntegration_WhatATransactionWritesIsInvisibleToOthersUntilItCommits(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()

	err := w.inTx(t, func(tx port.AdminStorage) error {
		require.NoError(t, tx.CreateApplication(ctx, w.tn.id, w.application("pending")))

		_, _, _, inside := tx.(port.Storage).GetApplicationByClientID(ctx, w.tn.id, "pending")
		assert.NoError(t, inside, "the transaction sees its own write")
		assert.False(t, w.exists(t, "pending"), "and nobody else does")
		return nil
	})

	require.NoError(t, err)
	assert.True(t, w.exists(t, "pending"), "until it commits")
}

func TestIntegration_ATransactionInsideATransactionIsTheSameOne(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()
	create := func(tx port.Storage, clientID string) error {
		return tx.(port.AdminStorage).CreateApplication(ctx, w.tn.id, w.application(clientID))
	}

	t.Run("a failure outside undoes what the inner call did", func(t *testing.T) {
		err := w.inTx(t, func(outer port.AdminStorage) error {
			require.NoError(t, outer.(port.Storage).InTransaction(ctx, func(inner port.Storage) error {
				return create(inner, "nested-1")
			}), "the inner call returns without an error")
			return errDeliveryFailed
		})

		require.ErrorIs(t, err, errDeliveryFailed)
		assert.False(t, w.exists(t, "nested-1"), "the inner call did not commit by itself")
	})

	t.Run("a failure inside is passed up and undoes the whole of it", func(t *testing.T) {
		err := w.inTx(t, func(outer port.AdminStorage) error {
			require.NoError(t, create(outer.(port.Storage), "nested-2"))
			return outer.(port.Storage).InTransaction(ctx, func(port.Storage) error { return errDeliveryFailed })
		})

		require.ErrorIs(t, err, errDeliveryFailed)
		assert.False(t, w.exists(t, "nested-2"))
	})

	t.Run("and when nothing fails it commits", func(t *testing.T) {
		err := w.inTx(t, func(outer port.AdminStorage) error {
			return outer.(port.Storage).InTransaction(ctx, func(inner port.Storage) error { return create(inner, "nested-3") })
		})

		require.NoError(t, err)
		assert.True(t, w.exists(t, "nested-3"))
	})
}
