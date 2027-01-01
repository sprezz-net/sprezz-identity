package service_test

import (
	"context"
	"errors"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *userFixture) blockForm(user model.UserProfile) port.PatchUserCommand {
	return port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: user.PartitionID, ID: user.ID, Section: port.UserSectionStatus,
		EmailVerified: user.EmailVerified, Blocked: true, Lifecycle: user.LifecycleState,
	}
}

// Blocking a user ends what they hold in the same transaction, and the record says it was a block, as a warning.
func TestUserEvents_BlockingAUserEndsTheirAccessAndIsRecordedInTheSameTransaction(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.noConflicts()
	f.captureUpdate()

	require.NoError(t, f.svc.PatchUser(context.Background(), f.blockForm(alice)))

	stored := f.events.storedOfType(model.AdminUserBlockedEvent)
	require.Len(t, stored, 1, "written in the transaction of the change")
	assert.Equal(t, model.AuditSeverityWarning, stored[0].Severity)
	assert.Equal(t, "blocked", stored[0].Reason)
	assert.Equal(t, []model.AttributeChange{{Attribute: "blocked", Old: "false", New: "true"}}, stored[0].Changes)
	assert.Equal(t, []string{alice.ID.String()}, revokedIDs(f.events.revoked), "their sessions, refresh tokens and codes were ended with it")
	published := f.events.ofType(model.AdminUserBlockedEvent)
	require.Len(t, published, 1)
	assert.True(t, published[0].Persisted, "and the log has it, marked as stored so the table does not get it twice")
}

// A user who is blocked is not left half blocked because the record could not be kept.
func TestUserEvents_ABlockIsUndoneWhenItsRecordCannotBeKept(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.noConflicts()
	f.captureUpdate()
	f.events.storeErr = errors.New("the audit trail is down")

	err := f.svc.PatchUser(context.Background(), f.blockForm(alice))

	require.ErrorContains(t, err, "the audit trail is down")
	assert.Empty(t, f.events.stored)
	assert.Empty(t, f.events.published, "nothing is said for a change that did not happen")
}

// Getting access back is recorded too, with its own event, and ends nothing.
func TestUserEvents_UnblockingAUserIsAnUnblockEvent(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	alice.Blocked = true
	f.stubUsers(alice)
	f.noConflicts()
	f.captureUpdate()
	form := f.blockForm(alice)
	form.Blocked = false

	require.NoError(t, f.svc.PatchUser(context.Background(), form))

	assert.Len(t, f.events.storedOfType(model.AdminUserUnblockedEvent), 1)
	assert.Empty(t, f.events.revoked, "nothing is ended when access is given back")
}

// A status change that keeps access (the email was verified) is recorded as an update, and ends nothing.
func TestUserEvents_AStatusChangeThatKeepsAccessIsAnUpdateAndEndsNothing(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.noConflicts()
	f.captureUpdate()
	form := f.blockForm(alice)
	form.Blocked, form.EmailVerified = false, true

	require.NoError(t, f.svc.PatchUser(context.Background(), form))

	stored := f.events.storedOfType(model.AdminUserUpdatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, model.AuditSeverityNotice, stored[0].Severity)
	assert.Empty(t, f.events.revoked)
}

// A password is reset, the lockout ends, everything the old password gave ends, and it is recorded: one transaction. The event says
// it happened and who did it, and never the password.
func TestUserEvents_AResetPasswordEndsTheOldAccessAndIsRecordedWithoutThePassword(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.stubLocalProvider()
	f.crypto.HashCredentialMock.Return("the-stored-hash", nil)
	f.storage.SavePasswordCredentialMock.Return(nil)
	f.storage.ResetPasswordCountersMock.Return(nil)

	require.NoError(t, f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionPassword, NewPassword: "a-very-new-password-2",
	}))

	stored := f.events.storedOfType(model.AdminPasswordResetEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, model.AuditSeverityWarning, stored[0].Severity)
	assert.Equal(t, f.actor.ID, stored[0].Actor.ID)
	assert.Equal(t, []string{alice.ID.String()}, revokedIDs(f.events.revoked), "the sessions the old password opened are ended")
	for _, v := range append(mapValuesOf(stored[0].Details), stored[0].Reason) {
		assert.NotContains(t, v, "a-very-new-password-2")
		assert.NotContains(t, v, "the-stored-hash")
	}
	assert.Empty(t, stored[0].Changes, "a password is not an attribute that is listed")
}

func TestUserEvents_APasswordIsNotResetWhenTheRecordCannotBeKept(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.stubLocalProvider()
	f.crypto.HashCredentialMock.Return("hash", nil)
	f.storage.SavePasswordCredentialMock.Return(nil)
	f.storage.ResetPasswordCountersMock.Return(nil)
	f.events.storeErr = errors.New("the audit trail is down")

	err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionPassword, NewPassword: "a-very-new-password-2",
	})

	require.ErrorContains(t, err, "the audit trail is down")
	assert.Empty(t, f.events.published)
}
