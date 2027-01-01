package service_test

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user that is created is recorded with who made them, what they are called and whether they can sign in yet, never the password.
func TestUserEvents_ACreatedUserIsRecordedWithWhoMadeThemAndNeverThePassword(t *testing.T) {
	f := newUserFixture(t)
	f.stubLocalProvider()
	f.noConflicts()
	created := f.user("dee", userTestPartition)
	f.profiles.CreateUserProfileMock.Return(&created, nil)

	_, err := f.svc.CreateUser(context.Background(), port.CreateUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, Username: "dee", Email: "dee@example.com", Password: "a-good-password-1",
	})

	require.NoError(t, err)
	events := f.events.ofType(model.AdminUserCreatedEvent)
	require.Len(t, events, 1)
	assert.Equal(t, f.actor.ID, events[0].Actor.ID)
	assert.Equal(t, created.ID.String(), events[0].Target.ID)
	assert.Equal(t, "true", events[0].Details["has_password"], "that there is a password, and not what it is")
	for _, v := range append(mapValuesOf(events[0].Details), events[0].Reason) {
		assert.NotContains(t, v, "a-good-password-1")
	}
}

// Every change of a user is refused for a command that does not say who acts, and for an actor of another tenant.
func TestUserEvents_EveryChangeNeedsAnActorOfTheTenantOfTheUser(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.forbidWrites(t)
	ctx := context.Background()
	cases := map[string]struct {
		actor port.AdminActor
		want  error
	}{
		"nobody":                     {port.AdminActor{}, port.ErrActorRequired},
		"an actor of another tenant": {port.UserActor(uuid.New(), uuid.New(), "local"), port.ErrForbidden},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, createErr := f.svc.CreateUser(ctx, port.CreateUserCommand{Actor: c.actor, TenantID: f.tenantID, PartitionID: userTestPartition, Username: "x", Email: "x@example.com"})
			assert.ErrorIs(t, createErr, c.want)
			assert.ErrorIs(t, f.svc.PatchUser(ctx, port.PatchUserCommand{Actor: c.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionStatus}), c.want)
			assert.ErrorIs(t, f.svc.DeleteUser(ctx, port.DeleteUserCommand{Actor: c.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Confirmation: "alice"}), c.want)
			assert.ErrorIs(t, f.svc.UnlockUser(ctx, port.UnlockUserCommand{Actor: c.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID}), c.want)
			assert.ErrorIs(t, f.svc.UnlinkIdentity(ctx, port.UnlinkIdentityCommand{Actor: c.actor, TenantID: f.tenantID, PartitionID: userTestPartition, UserID: alice.ID}), c.want)
		})
	}
	assert.Empty(t, f.events.published)
	assert.Empty(t, f.events.stored)
	assert.Empty(t, f.events.revoked)
}

// A new name is recorded with the attributes that changed, after it is saved, and a save that changes nothing is not an event.
func TestUserEvents_AChangeOfTheProfileIsRecordedWithTheAttributesThatChanged(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.noConflicts()
	f.captureUpdate()

	require.NoError(t, f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionProfile,
		Username: "alice", FirstName: "Alicia", LastName: alice.LastName, Email: alice.Email,
	}))

	events := f.events.ofType(model.AdminUserUpdatedEvent)
	require.Len(t, events, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "first_name", Old: "First", New: "Alicia"}}, events[0].Changes)
	assert.Equal(t, "profile", events[0].Details["section"])
	assert.Empty(t, f.events.stored, "a routine change is not in the transaction of the change")
}

func TestUserEvents_ASaveThatChangesNothingIsNotAnEvent(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.noConflicts()
	f.captureUpdate()

	require.NoError(t, f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionProfile,
		Username: alice.PreferredUsername, FirstName: alice.FirstName, LastName: alice.LastName, Email: alice.Email,
	}))

	assert.Empty(t, f.events.published)
	assert.Empty(t, f.events.stored)
}

// Unlocking an account is what an administrator does for a user who was locked out, often on purpose by someone else: it is recorded.
func TestUserEvents_UnlockingAnAccountIsRecordedWithWhoDidIt(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.stubLocalProvider()
	f.storage.ResetPasswordCountersMock.Return(nil)

	require.NoError(t, f.svc.UnlockUser(context.Background(), port.UnlockUserCommand{Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID}))

	events := f.events.ofType(model.AccountUnlockedEvent)
	require.Len(t, events, 1)
	assert.Equal(t, f.actor.ID, events[0].Actor.ID)
	assert.Equal(t, alice.ID.String(), events[0].Target.ID)
}
