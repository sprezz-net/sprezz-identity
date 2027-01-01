package service_test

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

// Deleting a user ends what they hold and records it, as a warning, in one transaction.
func TestUserEvents_ADeletedUserLosesEverythingAndIsRecordedInTheSameTransaction(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.admin.DeleteUserProfileMock.Return(nil)

	require.NoError(t, f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Confirmation: "alice",
	}))

	stored := f.events.storedOfType(model.AdminUserDeletedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, model.AuditSeverityWarning, stored[0].Severity)
	assert.Equal(t, "alice", stored[0].Details["username"], "who the user was, because they are gone")
	assert.Equal(t, []string{alice.ID.String()}, revokedIDs(f.events.revoked))
}

func TestUserEvents_AUserIsNotDeletedWhenTheRecordCannotBeKept(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.admin.DeleteUserProfileMock.Return(nil)
	f.events.storeErr = errors.New("the audit trail is down")

	err := f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Confirmation: "alice",
	})

	require.ErrorContains(t, err, "the audit trail is down")
	assert.Empty(t, f.events.published)
}

// A refused change is not recorded: the guards come before anything is written.
func TestUserEvents_ARefusedChangeLeavesNoRecordAndEndsNothing(t *testing.T) {
	f := newUserFixture(t)
	me := f.user("root", userTestAdminPartition)
	f.stubUsers(me)
	f.forbidWrites(t)

	err := f.svc.DeleteUser(context.Background(), port.DeleteUserCommand{
		Actor: f.actorUser(me.ID), TenantID: f.tenantID, PartitionID: userTestAdminPartition, ID: me.ID, Confirmation: "root",
	})

	require.ErrorIs(t, err, port.ErrOwnAccount)
	assert.Empty(t, f.events.stored)
	assert.Empty(t, f.events.published)
	assert.Empty(t, f.events.revoked)
}

// Removing a sign-in method ends what the user was granted through it, and is recorded in the transaction.
func TestUserEvents_UnlinkingASignInMethodIsRecordedInTheTransaction(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	sso, local := uuid.New(), uuid.New()
	f.storage.GetUserIdentitiesByProfileIDMock.Return([]model.UserIdentity{{IdentityProviderID: sso}, {IdentityProviderID: local}}, nil)
	f.admin.DecoupleIdentityMock.Return(nil)

	require.NoError(t, f.svc.UnlinkIdentity(context.Background(), port.UnlinkIdentityCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, UserID: alice.ID, IdentityProviderID: sso,
	}))

	stored := f.events.storedOfType(model.UnlinkIdentityEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, sso.String(), stored[0].Details["provider_id"])
	assert.Equal(t, alice.ID.String(), stored[0].Target.ID)
}

func TestUserEvents_ASignInMethodIsNotRemovedWhenTheRecordCannotBeKept(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	sso, local := uuid.New(), uuid.New()
	f.storage.GetUserIdentitiesByProfileIDMock.Return([]model.UserIdentity{{IdentityProviderID: sso}, {IdentityProviderID: local}}, nil)
	f.admin.DecoupleIdentityMock.Return(nil)
	f.events.storeErr = errors.New("the audit trail is down")

	err := f.svc.UnlinkIdentity(context.Background(), port.UnlinkIdentityCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, UserID: alice.ID, IdentityProviderID: sso,
	})

	require.ErrorContains(t, err, "the audit trail is down")
	assert.Empty(t, f.events.published)
}
