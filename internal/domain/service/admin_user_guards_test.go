package service_test

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *userFixture) forbidWrites(t *testing.T) {
	t.Helper()
	f.admin.UpdateUserProfileMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, part int64, p model.UserProfile) error {
		t.Error("a refused change must not be written")
		return nil
	})
	f.admin.DeleteUserProfileMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, part int64, id uuid.UUID) error {
		t.Error("a refused deletion must not reach storage")
		return nil
	})
}

func TestDeleteUser_RequiresTheTypedUsername(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.forbidWrites(t)

	err := f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
		Actor: f.actorUser(uuid.New()), TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Confirmation: "bob",
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "confirmation")
}

func TestDeleteUser_OrdinaryUserIsDeleted(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.admin.DeleteUserProfileMock.Return(nil)

	require.NoError(t, f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
		Actor: f.actorUser(uuid.New()), TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Confirmation: "alice",
	}))
}

func TestDeleteUser_AdministratorsAreProtected(t *testing.T) {
	t.Run("never their own account", func(t *testing.T) {
		f := newUserFixture(t)
		root := f.user("root", userTestAdminPartition)
		other := f.user("other", userTestAdminPartition)
		f.stubUsers(root, other)
		f.forbidWrites(t)

		err := f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
			Actor: f.actorUser(root.ID), TenantID: f.tenantID, PartitionID: userTestAdminPartition, ID: root.ID, Confirmation: "root",
		})
		assert.ErrorIs(t, err, port.ErrOwnAccount)
	})

	t.Run("never the last administrator who can sign in", func(t *testing.T) {
		f := newUserFixture(t)
		last := f.user("last", userTestAdminPartition)
		blocked := f.user("blocked", userTestAdminPartition)
		blocked.Blocked = true
		f.stubUsers(last, blocked)
		f.forbidWrites(t)

		err := f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
			Actor: f.actorUser(uuid.New()), TenantID: f.tenantID, PartitionID: userTestAdminPartition, ID: last.ID, Confirmation: "last",
		})
		assert.ErrorIs(t, err, port.ErrLastAdministrator, "a blocked administrator does not count as a remaining one")
	})

	t.Run("another administrator may be deleted while a second one remains", func(t *testing.T) {
		f := newUserFixture(t)
		a, b := f.user("a", userTestAdminPartition), f.user("b", userTestAdminPartition)
		f.stubUsers(a, b)
		f.admin.DeleteUserProfileMock.Return(nil)

		require.NoError(t, f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
			Actor: f.actorUser(a.ID), TenantID: f.tenantID, PartitionID: userTestAdminPartition, ID: b.ID, Confirmation: "b",
		}))
	})
}

func TestDeleteUser_UnknownUser(t *testing.T) {
	f := newUserFixture(t)
	f.stubUsers()

	err := f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: uuid.New(), Confirmation: "x"})
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound)
}

func TestPatchUserStatus_BlockingAdministratorsIsGuarded(t *testing.T) {
	block := func(f *userFixture, target, acting model.UserProfile) error {
		return f.svc.PatchUser(context.Background(), port.PatchUserCommand{
			Actor: f.actorUser(acting.ID), TenantID: f.tenantID, PartitionID: target.PartitionID, ID: target.ID,
			Section: port.UserSectionStatus, Blocked: true, Lifecycle: model.LifecycleActivated,
		})
	}

	t.Run("not yourself", func(t *testing.T) {
		f := newUserFixture(t)
		me, other := f.user("me", userTestAdminPartition), f.user("other", userTestAdminPartition)
		f.stubUsers(me, other)
		f.forbidWrites(t)
		assert.ErrorIs(t, block(f, me, me), port.ErrOwnAccount)
	})

	t.Run("not the last one", func(t *testing.T) {
		f := newUserFixture(t)
		only := f.user("only", userTestAdminPartition)
		f.stubUsers(only)
		f.forbidWrites(t)
		assert.ErrorIs(t, block(f, only, f.user("someone", userTestAdminPartition)), port.ErrLastAdministrator)
	})

	t.Run("an ordinary user can be blocked", func(t *testing.T) {
		f := newUserFixture(t)
		alice := f.user("alice", userTestPartition)
		f.stubUsers(alice)
		f.noConflicts()
		saved := f.captureUpdate()

		require.NoError(t, block(f, alice, f.user("admin", userTestAdminPartition)))
		assert.True(t, saved.Blocked)
	})

	t.Run("deactivating an administrator is guarded like blocking", func(t *testing.T) {
		f := newUserFixture(t)
		me, other := f.user("me", userTestAdminPartition), f.user("other", userTestAdminPartition)
		f.stubUsers(me, other)
		f.forbidWrites(t)

		err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
			Actor: f.actorUser(me.ID), TenantID: f.tenantID, PartitionID: me.PartitionID, ID: me.ID,
			Section: port.UserSectionStatus, Lifecycle: model.LifecycleDeactivated,
		})
		assert.ErrorIs(t, err, port.ErrOwnAccount)
	})
}

func TestUnlinkIdentity_KeepsTheLastSignInMethod(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	sso, local := uuid.New(), uuid.New()
	f.admin.DecoupleIdentityMock.Optional().Set(func(ctx context.Context, u, p uuid.UUID) error {
		t.Error("the last sign-in method must not be removed")
		return nil
	})

	f.storage.GetUserIdentitiesByProfileIDMock.Return([]model.UserIdentity{{IdentityProviderID: sso}}, nil)
	cmd := port.UnlinkIdentityCommand{Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, UserID: alice.ID, IdentityProviderID: sso}
	assert.ErrorIs(t, f.svc.UnlinkIdentity(context.Background(), cmd), port.ErrLastSignInMethod)

	f.storage.GetUserIdentitiesByProfileIDMock.Return([]model.UserIdentity{{IdentityProviderID: sso}, {IdentityProviderID: local}}, nil)
	cmd.IdentityProviderID = uuid.New()
	assert.ErrorIs(t, f.svc.UnlinkIdentity(context.Background(), cmd), port.ErrIdentityNotFound, "a method the user does not have")
}

func TestUnlinkIdentity_RemovesOneOfSeveral(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	sso, local := uuid.New(), uuid.New()
	f.storage.GetUserIdentitiesByProfileIDMock.Return([]model.UserIdentity{{IdentityProviderID: sso}, {IdentityProviderID: local}}, nil)
	f.admin.DecoupleIdentityMock.Expect(context.Background(), alice.ID, sso).Return(nil)

	require.NoError(t, f.svc.UnlinkIdentity(context.Background(), port.UnlinkIdentityCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, UserID: alice.ID, IdentityProviderID: sso,
	}))
}

func TestGetUser_ReportsLinksAndLockout(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	local := f.stubLocalProvider()
	until := time.Now().Add(time.Hour)
	f.storage.GetUserIdentitiesByProfileIDMock.Return([]model.UserIdentity{{IdentityProviderID: local.ID}}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{BlockedUntil: &until}, nil)

	detail, err := f.svc.GetUser(context.Background(), f.tenantID, userTestPartition, alice.ID)
	require.NoError(t, err)
	require.Len(t, detail.Links, 1)
	assert.Equal(t, "Local", detail.Links[0].ProviderName)
	assert.True(t, detail.HasPassword)
	assert.True(t, detail.Locked)
}

func TestListUsers_AcrossPartitionsIsDeterministic(t *testing.T) {
	f := newUserFixture(t)
	f.stubUsers(f.user("zoe", userTestPartition), f.user("Adam", userTestAdminPartition), f.user("bea", userTestPartition))

	users, err := f.svc.ListUsers(context.Background(), f.tenantID, 0)
	require.NoError(t, err)
	names := []string{}
	for _, u := range users {
		names = append(names, u.PreferredUsername)
	}
	assert.Equal(t, []string{"Adam", "bea", "zoe"}, names, "sorted by username regardless of partition order")
}

func TestUnlockUser_ClearsTheLocalLockout(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	local := f.stubLocalProvider()
	f.storage.ResetPasswordCountersMock.Expect(context.Background(), f.tenantID, userTestPartition, alice.ID, local.ID).Return(nil)

	require.NoError(t, f.svc.UnlockUser(context.Background(), port.UnlockUserCommand{TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Actor: f.actor}))
}
