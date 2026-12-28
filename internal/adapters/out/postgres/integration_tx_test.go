package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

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

// Creating a tenant is several writes: the tenant, its default partition, a second partition, a provider and a group
// of the administrative tenant. When they are made inside InTransaction a failure at the end has to take all of them
// back, and the same request has to work the next time.
func TestIntegration_ACreatedTenantIsGoneWhenALaterStepOfTheTransactionFails(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()
	newTenant := model.Tenant{
		ID: uuid.New(), Name: "Acme", Domain: "acme-tx.example.com", IsActive: true, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}},
	}
	usageBefore, err := w.s.GetAllTenantUsage(ctx)
	require.NoError(t, err)

	provision := func(tx port.AdminStorage) error {
		require.NoError(t, tx.CreateTenant(ctx, newTenant))
		partition, err := tx.CreatePartition(ctx, newTenant.ID, "Admin", "admin")
		require.NoError(t, err)
		require.NoError(t, tx.CreateIdentityProvider(ctx, newTenant.ID, model.IdentityProvider{
			ID: uuid.New(), TenantID: newTenant.ID, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "admin-sso",
			Name: "SSO", PartitionID: partition.ID, Issuer: "https://admin.example.com",
		}))
		return tx.CreateApplicationGroup(ctx, w.tn.id, testGroupRow(w.tn.id, "console-"+newTenant.ID.String(), true, w.tn.localIDP))
	}

	err = w.inTx(t, func(tx port.AdminStorage) error {
		require.NoError(t, provision(tx))
		return errDeliveryFailed
	})

	require.ErrorIs(t, err, errDeliveryFailed)
	_, err = w.s.ResolveTenantByDomain(ctx, newTenant.Domain)
	assert.ErrorIs(t, err, port.ErrTenantNotFound, "the tenant is gone and its domain is free")
	_, err = w.s.GetGroupByName(ctx, w.tn.id, "console-"+newTenant.ID.String())
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "so is the group made in the other tenant")
	usageAfter, err := w.s.GetAllTenantUsage(ctx)
	require.NoError(t, err)
	assert.ElementsMatch(t, usageBefore, usageAfter, "no partition, provider or group is left anywhere")

	require.NoError(t, w.inTx(t, provision), "and the same writes commit when nothing fails")
	kept, err := w.s.ResolveTenantByDomain(ctx, newTenant.Domain)
	require.NoError(t, err)
	assert.Equal(t, newTenant.ID, kept.ID)
}

// Outside a transaction the two multi-row writes still commit on their own, as before.
func TestIntegration_ATenantAndAGroupCreatedOutsideATransactionAreKept(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()
	tenant := model.Tenant{ID: uuid.New(), Name: "Solo", Domain: "solo.example.com", IsActive: true, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}}}

	require.NoError(t, w.s.CreateTenant(ctx, tenant))
	require.NoError(t, w.s.CreateApplicationGroup(ctx, w.tn.id, testGroupRow(w.tn.id, "solo-group", false, w.tn.localIDP)))

	parts, err := w.s.GetPartitions(ctx, tenant.ID)
	require.NoError(t, err)
	assert.Len(t, parts, 1, "the tenant has its default partition")
	group, err := w.s.GetGroupByName(ctx, w.tn.id, "solo-group")
	require.NoError(t, err)
	assert.Equal(t, []uuid.UUID{w.tn.localIDP}, group.AllowedIDPIDs, "and the group its provider links")
}

// A domain belongs to one tenant. Another tenant asking for it is a conflict the caller can recognise, and the tenant
// that has it is not changed; saving a tenant again, even to another domain, is still an update.
func TestIntegration_ATenantDomainThatIsTakenIsAConflict(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	owner := seedTenant(t, s, "taken.example.com", false)

	err := s.CreateTenant(ctx, model.Tenant{ID: uuid.New(), Name: "Impostor", Domain: "taken.example.com", IsActive: true, CreatedAt: time.Now(),
		Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}}})

	require.ErrorIs(t, err, port.ErrAlreadyExists)
	kept, err := s.ResolveTenantByDomain(ctx, "taken.example.com")
	require.NoError(t, err)
	assert.Equal(t, owner.id, kept.ID)
	assert.Equal(t, "taken.example.com", kept.Name, "the name of the tenant that has the domain is unchanged")

	kept.Domain = "moved.example.com"
	require.NoError(t, s.CreateTenant(ctx, *kept), "the owner itself may still change its domain")
	_, err = s.ResolveTenantByDomain(ctx, "moved.example.com")
	require.NoError(t, err)
}

// Two creations of one domain at the same moment, in a transaction each: one wins and the other is refused as a
// conflict, and the loser leaves nothing behind.
func TestIntegration_TwoTransactionsCreatingOneDomainLeaveOneTenant(t *testing.T) {
	w := newTxWorld(t)
	ctx := context.Background()

	for round := range 15 {
		domain := fmt.Sprintf("race-%d.example.com", round)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = w.s.InTransaction(ctx, func(txRepo port.Storage) error {
					tx := txRepo.(port.AdminStorage)
					return tx.CreateTenant(ctx, model.Tenant{ID: uuid.New(), Name: domain, Domain: domain, IsActive: true, CreatedAt: time.Now(),
						Config: model.TenantConfig{PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}, RedirectWhitelist: []string{}}})
				})
			}()
		}
		wg.Wait()

		won := 0
		for _, err := range errs {
			if err == nil {
				won++
			} else {
				assert.ErrorIs(t, err, port.ErrAlreadyExists, "the loser is told the domain is taken")
			}
		}
		assert.Equal(t, 1, won, "round %d: exactly one transaction creates the tenant", round)
	}
}
