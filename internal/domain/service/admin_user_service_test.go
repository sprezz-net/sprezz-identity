package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errNotFound is what storage reports for a missing user.
var errNotFound = port.ErrUserProfileNotFound

const (
	userTestPartition      = int64(7)
	userTestAdminPartition = int64(9)
)

type userFixture struct {
	svc      *service.AdminUserService
	storage  *portmock.StorageMock
	admin    *portmock.AdminStorageMock
	crypto   *portmock.CryptoMock
	profiles *portmock.UserProfileUseCaseMock
	tenantID uuid.UUID
	// actor is an administrator of the tenant, as the console makes one from its session.
	actor port.AdminActor
	// events is what the transactions wrote to the audit store, and what was published after them.
	events *tenantEvents
}

func newUserFixture(t *testing.T) *userFixture {
	t.Helper()
	mc := minimock.NewController(t)
	storage, admin, crypto := portmock.NewStorageMock(mc), portmock.NewAdminStorageMock(mc), portmock.NewCryptoMock(mc)
	profiles := portmock.NewUserProfileUseCaseMock(mc)
	tenantID := uuid.New()
	events := &tenantEvents{}
	f := &userFixture{
		svc:      service.NewAdminUserService(storage, admin, crypto, portmock.NewMockClock(time.Now()), profiles).WithEvent(events),
		storage:  storage,
		admin:    admin,
		crypto:   crypto,
		profiles: profiles,
		tenantID: tenantID,
		actor:    port.UserActor(tenantID, uuid.New(), "local"),
		events:   events,
	}
	storage.ResolveTenantByUUIDMock.Optional().Return(&model.Tenant{ID: tenantID, Domain: "users.example.com", IsActive: true}, nil)
	// What a change does to the access of the user is recorded by the test that looks at it; the others let it happen.
	storage.RevokeUserAccessMock.Optional().Set(func(_ context.Context, _ uuid.UUID, id uuid.UUID) error {
		events.revoked = append(events.revoked, id)
		return nil
	})
	storage.RevokeProviderGrantsMock.Optional().Return(nil)
	storage.InTransactionMock.Optional().Set(func(_ context.Context, fn func(port.Storage) error) error {
		before := len(events.stored)
		if err := fn(txRepo{storage, admin, events}); err != nil {
			events.stored = events.stored[:before]
			return err
		}
		return nil
	})
	storage.GetPartitionsMock.Optional().Return([]model.Partition{
		{ID: userTestPartition, Name: "customers", AliasName: "customers"},
		{ID: userTestAdminPartition, Name: "admins", AliasName: model.AdminPartitionAliasName},
	}, nil)
	return f
}

// actorUser is the administrator with this profile id: the person who is signed in to the console of the tenant.
func (f *userFixture) actorUser(id uuid.UUID) port.AdminActor {
	return port.AdminActor{Kind: model.AuditActorUser, ID: id.String(), TenantID: f.tenantID, Via: "local"}
}

func (f *userFixture) user(username string, partition int64) model.UserProfile {
	return model.UserProfile{
		ID: uuid.New(), TenantID: f.tenantID, PartitionID: partition, PreferredUsername: username,
		FirstName: "First", LastName: "Last", Name: "First Last", Email: username + "@example.com",
		LifecycleState: model.LifecycleActivated,
	}
}

// stubUsers makes the storage return exactly these users, by ID and as a partition listing.
func (f *userFixture) stubUsers(users ...model.UserProfile) {
	f.storage.GetUserProfileByIDMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, part int64, id uuid.UUID) (*model.UserProfile, error) {
		for _, u := range users {
			if u.ID == id && u.PartitionID == part {
				clone := u
				return &clone, nil
			}
		}
		return nil, errNotFound
	})
	f.admin.GetUserProfilesByTenantMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, part int64) ([]model.UserProfile, error) {
		var out []model.UserProfile
		for _, u := range users {
			if u.PartitionID == part {
				out = append(out, u)
			}
		}
		return out, nil
	})
}

// captureUpdate records the profile written by UpdateUserProfile.
func (f *userFixture) captureUpdate() *model.UserProfile {
	saved := &model.UserProfile{}
	f.admin.UpdateUserProfileMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, part int64, p model.UserProfile) error {
		*saved = p
		return nil
	})
	return saved
}

// noConflicts reports that no other user holds the username or email address.
func (f *userFixture) noConflicts() {
	f.storage.GetUserProfileByPreferredUsernameMock.Optional().Return(nil, errNotFound)
	f.storage.FindProfileByEmailMock.Optional().Return(nil, errNotFound)
}

func TestCreateUser_UsesTheLocalProviderAndActivatesOnlyWithAPassword(t *testing.T) {
	cases := map[string]struct {
		password string
		state    model.ProfileLifecycleState
	}{
		"with a password":    {"a-good-password", model.LifecycleActivated},
		"without a password": {"", model.LifecycleCreated},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newUserFixture(t)
			local := f.stubLocalProvider()
			f.noConflicts()
			var got port.CreateUserProfileCommand
			f.profiles.CreateUserProfileMock.Set(func(ctx context.Context, cmd port.CreateUserProfileCommand) (*model.UserProfile, error) {
				got = cmd
				return &model.UserProfile{ID: f.user("x", userTestPartition).ID}, nil
			})

			_, err := f.svc.CreateUser(context.Background(), port.CreateUserCommand{
				Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, Username: " dee ", Email: "dee@example.com", Password: tc.password,
			})

			require.NoError(t, err)
			assert.Equal(t, local.ID, got.IdentityProviderID)
			assert.Equal(t, "dee", got.Username, "input is trimmed")
			assert.Equal(t, tc.state, got.LifecycleState)
		})
	}
}

func TestCreateUser_Refusals(t *testing.T) {
	t.Run("invalid input is reported per field", func(t *testing.T) {
		f := newUserFixture(t)
		f.profiles.CreateUserProfileMock.Optional().Set(func(ctx context.Context, cmd port.CreateUserProfileCommand) (*model.UserProfile, error) {
			t.Error("invalid input must not create a user")
			return nil, nil
		})

		_, err := f.svc.CreateUser(context.Background(), port.CreateUserCommand{
			Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, Username: "a b", Email: "nope", Password: "short",
		})
		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "username")
		assert.Contains(t, verr.Fields, "email")
		assert.Contains(t, verr.Fields, "new_password")
	})

	t.Run("a partition without local accounts", func(t *testing.T) {
		f := newUserFixture(t)
		f.storage.GetIdentityProvidersMock.Return(nil, nil)

		_, err := f.svc.CreateUser(context.Background(), port.CreateUserCommand{
			Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, Username: "dee", Email: "dee@example.com",
		})
		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "partition_id")
	})

	t.Run("a taken username", func(t *testing.T) {
		f := newUserFixture(t)
		f.stubLocalProvider()
		other := f.user("dee", userTestPartition)
		f.storage.GetUserProfileByPreferredUsernameMock.Return(&other, nil)
		f.storage.FindProfileByEmailMock.Return(nil, errNotFound)

		_, err := f.svc.CreateUser(context.Background(), port.CreateUserCommand{
			Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, Username: "dee", Email: "dee@example.com",
		})
		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "username")
	})
}

func TestPatchUserProfile_OnlyTheNamedUserChanges(t *testing.T) {
	f := newUserFixture(t)
	alice, bob := f.user("alice", userTestPartition), f.user("bob", userTestPartition)
	f.stubUsers(alice, bob)
	f.noConflicts()
	var savedID uuid.UUID
	var saved model.UserProfile
	f.admin.UpdateUserProfileMock.Set(func(ctx context.Context, tID uuid.UUID, part int64, p model.UserProfile) error {
		savedID, saved = p.ID, p
		return nil
	})

	require.NoError(t, f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: bob.ID, Section: port.UserSectionProfile,
		Username: "bobby", FirstName: " Bob ", LastName: "Builder", Email: "bobby@example.com",
	}))

	assert.Equal(t, bob.ID, savedID, "the user named in the request is the one written")
	assert.Equal(t, "bobby", saved.PreferredUsername)
	assert.Equal(t, "Bob Builder", saved.Name, "the display name is recomputed from the parts")
	assert.Equal(t, model.LifecycleActivated, saved.LifecycleState, "sections that were not posted keep their values")
	assert.False(t, saved.Blocked)
}

func TestPatchUserProfile_Validation(t *testing.T) {
	cases := map[string]struct {
		cmd   port.PatchUserCommand
		field string
	}{
		"empty username":    {port.PatchUserCommand{Username: "", Email: "a@example.com"}, "username"},
		"bad characters":    {port.PatchUserCommand{Username: "a b", Email: "a@example.com"}, "username"},
		"long username":     {port.PatchUserCommand{Username: string(make([]byte, 65)), Email: "a@example.com"}, "username"},
		"missing email":     {port.PatchUserCommand{Username: "alice"}, "email"},
		"malformed email":   {port.PatchUserCommand{Username: "alice", Email: "not-an-email"}, "email"},
		"display name form": {port.PatchUserCommand{Username: "alice", Email: "A <a@example.com>"}, "email"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newUserFixture(t)
			alice := f.user("alice", userTestPartition)
			f.stubUsers(alice)
			f.forbidWrites(t)

			tc.cmd.TenantID, tc.cmd.PartitionID, tc.cmd.ID, tc.cmd.Section = f.tenantID, userTestPartition, alice.ID, port.UserSectionProfile
			tc.cmd.Actor = f.actor
			var verr *port.ValidationError
			require.ErrorAs(t, f.svc.PatchUser(context.Background(), tc.cmd), &verr)
			assert.Contains(t, verr.Fields, tc.field)
		})
	}
}

func TestPatchUserProfile_TakenUsernameOrEmailIsReportedPerField(t *testing.T) {
	f := newUserFixture(t)
	alice, bob := f.user("alice", userTestPartition), f.user("bob", userTestPartition)
	f.stubUsers(alice, bob)
	f.forbidWrites(t)
	f.storage.GetUserProfileByPreferredUsernameMock.Return(&alice, nil)
	f.storage.FindProfileByEmailMock.Return(&alice, nil)

	err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: bob.ID, Section: port.UserSectionProfile,
		Username: "alice", Email: "alice@example.com",
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "username")
	assert.Contains(t, verr.Fields, "email")
}

func TestPatchUserStatus_RejectsUnknownLifecycle(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.forbidWrites(t)

	err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionStatus, Lifecycle: "HACKED",
	})
	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "lifecycle")
}

func TestPatchUser_UnknownSectionAndUnknownUser(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)

	var verr *port.ValidationError
	require.ErrorAs(t, f.svc.PatchUser(context.Background(), port.PatchUserCommand{Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: "bogus"}), &verr)

	err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: uuid.New(), Section: port.UserSectionProfile})
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound)
}

func (f *userFixture) stubLocalProvider() model.IdentityProvider {
	local := model.IdentityProvider{ID: uuid.New(), IDPType: model.UsernamePasswordIDPType, PartitionID: userTestPartition, Alias: "username-password", Name: "Local"}
	f.storage.GetIdentityProvidersMock.Optional().Return([]model.IdentityProvider{local}, nil)
	return local
}

func TestPatchUserPassword_HashesSavesAndEndsTheLockout(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	local := f.stubLocalProvider()
	f.crypto.HashCredentialMock.Expect("a-new-password").Return("hashed", nil)
	var saved model.PasswordCredential
	f.storage.SavePasswordCredentialMock.Set(func(ctx context.Context, c model.PasswordCredential) error {
		saved = c
		return nil
	})
	f.storage.ResetPasswordCountersMock.Expect(context.Background(), f.tenantID, userTestPartition, alice.ID, local.ID).Return(nil)

	require.NoError(t, f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionPassword, NewPassword: "a-new-password",
	}))
	assert.Equal(t, "hashed", saved.Argon2Hash)
	assert.Equal(t, alice.ID, saved.UserProfileID)
	assert.Equal(t, local.ID, saved.IdentityProviderID)
}

// The old handler ignored the error of the credential save, so a failed reset still reported success.
func TestPatchUserPassword_AFailedSaveIsReported(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.stubLocalProvider()
	f.crypto.HashCredentialMock.Return("hashed", nil)
	f.storage.SavePasswordCredentialMock.Return(errors.New("connection reset"))

	err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionPassword, NewPassword: "a-new-password",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed saving password")
}

func TestPatchUserPassword_PolicyIsEnforced(t *testing.T) {
	for name, password := range map[string]string{"empty": "", "blank": "        ", "short": "short", "long": string(make([]byte, 65))} {
		t.Run(name, func(t *testing.T) {
			f := newUserFixture(t)
			alice := f.user("alice", userTestPartition)
			f.stubUsers(alice)
			f.storage.SavePasswordCredentialMock.Optional().Set(func(ctx context.Context, c model.PasswordCredential) error {
				t.Error("a rejected password must not be stored")
				return nil
			})

			err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
				Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionPassword, NewPassword: password,
			})
			var verr *port.ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, "new_password")
		})
	}
}

func TestPatchUserPassword_PartitionWithoutLocalProvider(t *testing.T) {
	f := newUserFixture(t)
	alice := f.user("alice", userTestPartition)
	f.stubUsers(alice)
	f.storage.GetIdentityProvidersMock.Return(nil, nil)

	err := f.svc.PatchUser(context.Background(), port.PatchUserCommand{
		Actor: f.actor, TenantID: f.tenantID, PartitionID: userTestPartition, ID: alice.ID, Section: port.UserSectionPassword, NewPassword: "a-new-password",
	})
	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields["new_password"], "no local accounts provider")
}
