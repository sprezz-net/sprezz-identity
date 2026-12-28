package memory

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

// The memory adapter stands in for Postgres in the tests of the services, so a user has to behave here as it does there.
// These tests ask of it what integration_user_test.go asks of Postgres.

// userWorld is a tenant with one partition and a second tenant, to prove that nothing crosses over.
type userWorld struct {
	s                   *Storage
	tenant, otherTenant uuid.UUID
	partition           int64
	alias               string
	local, sso          uuid.UUID // two providers of the tenant
}

func newUserWorld(t *testing.T) userWorld {
	t.Helper()
	w := userWorld{s: NewStorage("production"), tenant: uuid.New(), otherTenant: uuid.New(), local: uuid.New(), sso: uuid.New()}
	require.NoError(t, w.s.CreateTenant(context.Background(), model.Tenant{ID: w.tenant, Domain: w.tenant.String() + ".example.com", IsActive: true}))
	part, err := w.s.CreatePartition(context.Background(), w.tenant, "Main", "main")
	require.NoError(t, err)
	w.partition, w.alias = part.ID, part.AliasName
	return w
}

func (w userWorld) user(t *testing.T, tenant uuid.UUID, username string) model.UserProfile {
	t.Helper()
	u := model.UserProfile{
		ID: uuid.New(), TenantID: tenant, PartitionID: w.partition, PreferredUsername: username, FirstName: username, Name: username,
		Email: username + "@example.com", LifecycleState: model.LifecycleActivated,
	}
	require.NoError(t, w.s.SaveUserProfile(context.Background(), tenant, w.partition, u))
	return u
}

// couple links a user to a provider the way a sign-in does.
func (w userWorld) couple(t *testing.T, u model.UserProfile, provider uuid.UUID, external string) model.UserIdentity {
	t.Helper()
	identity := model.UserIdentity{ID: uuid.New(), UserProfileID: u.ID, IdentityProviderID: provider, ExternalIdentityID: external, LoginCount: 3, CoupledAt: time.Now()}
	require.NoError(t, w.s.UpsertUserIdentity(context.Background(), u.TenantID, w.partition, identity))
	return identity
}

func TestUserProfile_IsFoundByEveryKeyAndKeepsEveryField(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	in := model.UserProfile{
		ID: uuid.New(), TenantID: w.tenant, PartitionID: w.partition, PreferredUsername: "carol", FirstName: "Carol", LastName: "Danvers",
		Name: "Carol Danvers", Email: "carol@example.com", EmailVerified: true, LifecycleState: model.LifecycleInvited, Blocked: true,
	}
	require.NoError(t, w.s.SaveUserProfile(ctx, w.tenant, w.partition, in))

	lookups := map[string]func() (*model.UserProfile, error){
		"by ID": func() (*model.UserProfile, error) { return w.s.GetUserProfileByID(ctx, w.tenant, w.partition, in.ID) },
		"by username": func() (*model.UserProfile, error) {
			return w.s.GetUserProfileByPreferredUsername(ctx, w.tenant, w.partition, "carol")
		},
		"by email, the sign-in way": func() (*model.UserProfile, error) {
			return w.s.FindProfileByEmail(ctx, w.tenant, w.partition, "carol@example.com")
		},
		"by the alias of the partition": func() (*model.UserProfile, error) {
			return w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.tenant, w.alias, in.ID)
		},
	}
	for name, lookup := range lookups {
		t.Run(name, func(t *testing.T) {
			got, err := lookup()

			require.NoError(t, err)
			assert.Equal(t, in, *got)
		})
	}

	got, _ := w.s.GetUserProfileByID(ctx, w.tenant, w.partition, in.ID)
	got.PreferredUsername = "changed outside"
	again, _ := w.s.GetUserProfileByID(ctx, w.tenant, w.partition, in.ID)
	assert.Equal(t, "carol", again.PreferredUsername, "what is returned is a copy: changing it does not change the store")
}

func TestUserProfile_IsNotFoundOutsideItsTenantAndPartition(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	p := w.partition

	misses := map[string]func() error{
		"ID unknown":          func() error { _, err := w.s.GetUserProfileByID(ctx, w.tenant, p, uuid.New()); return err },
		"ID, other tenant":    func() error { _, err := w.s.GetUserProfileByID(ctx, w.otherTenant, p, alice.ID); return err },
		"ID, other partition": func() error { _, err := w.s.GetUserProfileByID(ctx, w.tenant, p+999, alice.ID); return err },
		"username unknown":    func() error { _, err := w.s.GetUserProfileByPreferredUsername(ctx, w.tenant, p, "nobody"); return err },
		"username, other tenant": func() error {
			_, err := w.s.GetUserProfileByPreferredUsername(ctx, w.otherTenant, p, "alice")
			return err
		},
		"username, other partition": func() error {
			_, err := w.s.GetUserProfileByPreferredUsername(ctx, w.tenant, p+999, "alice")
			return err
		},
		"email unknown":       func() error { _, err := w.s.FindProfileByEmail(ctx, w.tenant, p, "nobody@example.com"); return err },
		"email, other tenant": func() error { _, err := w.s.FindProfileByEmail(ctx, w.otherTenant, p, alice.Email); return err },
		"alias unknown": func() error {
			_, err := w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.tenant, "no-such-alias", alice.ID)
			return err
		},
		"alias, other tenant": func() error {
			_, err := w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.otherTenant, w.alias, alice.ID)
			return err
		},
		"alias of another partition of the tenant": func() error {
			second, err := w.s.CreatePartition(ctx, w.tenant, "Second", "second")
			require.NoError(t, err)
			_, err = w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.tenant, second.AliasName, alice.ID)
			return err
		},
	}
	for name, miss := range misses {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, miss(), port.ErrUserProfileNotFound)
		})
	}
}

func TestUserProfile_AUsernameOrAnEmailIsUniqueInAPartitionOnly(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	first := w.user(t, w.tenant, "alice")
	clash := func(tenant uuid.UUID, partition int64, username, email string) error {
		return w.s.SaveUserProfile(ctx, tenant, partition, model.UserProfile{ID: uuid.New(), TenantID: tenant, PartitionID: partition, PreferredUsername: username, Email: email})
	}

	assert.ErrorIs(t, clash(w.tenant, w.partition, "alice", "other@example.com"), port.ErrUsernameAlreadyExists)
	assert.ErrorIs(t, clash(w.tenant, w.partition, "someone", first.Email), port.ErrEmailAlreadyExists)
	assert.ErrorIs(t, clash(w.tenant, w.partition, "alice", first.Email), port.ErrUsernameAlreadyExists, "when both clash, the username is what is named")
	assert.NoError(t, clash(w.tenant, w.partition+1, "alice", first.Email), "the same in another partition is another person")
	assert.NoError(t, clash(w.otherTenant, w.partition, "alice", first.Email), "and so is the same in another tenant")
}

func TestUserProfile_AreListedWithinTheirPartitionAndTenantOnly(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	for _, name := range []string{"carol", "alice", "bob"} {
		w.user(t, w.tenant, name)
	}
	w.user(t, w.otherTenant, "mallory")
	require.NoError(t, w.s.SaveUserProfile(ctx, w.tenant, w.partition+1, model.UserProfile{ID: uuid.New(), TenantID: w.tenant, PartitionID: w.partition + 1, PreferredUsername: "dave"}))

	got, err := w.s.GetUserProfilesByTenant(ctx, w.tenant, w.partition)

	require.NoError(t, err)
	names := make([]string, 0, len(got))
	for _, u := range got {
		names = append(names, u.PreferredUsername)
	}
	assert.ElementsMatch(t, []string{"alice", "bob", "carol"}, names, "neither the other partition nor the other tenant")
	none, err := w.s.GetUserProfilesByTenant(ctx, w.tenant, w.partition+999)
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestUserProfile_IsUpdatedAndDeletedInItsOwnTenantOnly(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	changed := alice
	changed.PreferredUsername, changed.Email, changed.FirstName, changed.LastName, changed.Name = "alicia", "alicia@example.com", "Alicia", "Keys", "Alicia Keys"
	changed.EmailVerified, changed.Blocked, changed.LifecycleState = true, true, model.LifecycleDeactivated

	assert.ErrorIs(t, w.s.UpdateUserProfile(ctx, w.otherTenant, w.partition, changed), port.ErrUserProfileNotFound, "another tenant changes nothing")
	assert.ErrorIs(t, w.s.DeleteUserProfile(ctx, w.otherTenant, w.partition, alice.ID), port.ErrUserProfileNotFound, "and deletes nothing")
	still, err := w.s.GetUserProfileByID(ctx, w.tenant, w.partition, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alice", still.PreferredUsername)

	require.NoError(t, w.s.UpdateUserProfile(ctx, w.tenant, w.partition, changed))

	got, err := w.s.GetUserProfileByID(ctx, w.tenant, w.partition, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alicia", got.PreferredUsername)
	assert.Equal(t, "alicia@example.com", got.Email)
	assert.Equal(t, "Alicia Keys", got.Name)
	assert.True(t, got.EmailVerified)
	assert.True(t, got.Blocked, "the flag that blocks a user is saved")
	assert.Equal(t, model.LifecycleDeactivated, got.LifecycleState, "and so is the state of its life")
	assert.False(t, got.UpdatedAt.IsZero())

	require.NoError(t, w.s.DeleteUserProfile(ctx, w.tenant, w.partition, alice.ID))
	assert.ErrorIs(t, w.s.DeleteUserProfile(ctx, w.tenant, w.partition, alice.ID), port.ErrUserProfileNotFound, "deleting twice reports not found")
}

func TestUserIdentity_IsFoundByEveryWayASignInNamesIt(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	linked := w.couple(t, alice, w.sso, "sub-alice-at-corp")
	w.couple(t, w.user(t, w.tenant, "bob"), w.sso, "sub-bob-at-corp")
	local := w.couple(t, alice, w.local, "alice")

	byExternal, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.sso, "sub-alice-at-corp")
	require.NoError(t, err)
	assert.Equal(t, linked.ID, byExternal.ID)
	assert.Equal(t, alice.ID, byExternal.UserProfileID)

	for _, identifier := range []string{"alice", "ALICE", " alice ", alice.Email, "Alice@Example.com"} {
		byName, err := w.s.GetUserIdentityByIdentifier(ctx, w.tenant, w.partition, w.local, identifier)
		require.NoError(t, err, "%q", identifier)
		assert.Equal(t, local.ID, byName.ID, "%q finds the identity of the user at that provider, whatever its case", identifier)
	}

	misses := map[string]func() error{
		"external ID unknown": func() error {
			_, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.local, "nobody")
			return err
		},
		"external ID, other provider": func() error {
			_, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.sso, "alice")
			return err
		},
		"identifier unknown": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.tenant, w.partition, w.local, "nobody")
			return err
		},
		"identifier, other tenant": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.otherTenant, w.partition, w.local, "alice")
			return err
		},
		"identifier, other provider": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.tenant, w.partition, uuid.New(), "alice")
			return err
		},
		"identifier, other partition": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.tenant, w.partition+999, w.local, "alice")
			return err
		},
	}
	for name, miss := range misses {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, miss(), port.ErrIdentityNotFound)
		})
	}
}

func TestUserIdentity_AreListedAndCanBeDecoupled(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	w.couple(t, alice, w.local, "alice")
	w.couple(t, alice, w.sso, "alice-at-corp")
	w.couple(t, w.user(t, w.tenant, "bob"), w.sso, "bob-at-corp")

	scoped, err := w.s.GetUserIdentitiesByProfileID(ctx, w.tenant, w.partition, alice.ID)
	require.NoError(t, err)
	assert.Len(t, scoped, 2)
	all, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.Len(t, all, 2, "only the identities of this user")

	require.NoError(t, w.s.DecoupleIdentity(ctx, alice.ID, w.sso))

	left, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, w.local, left[0].IdentityProviderID, "the other sign-in method stays")
	assert.ErrorIs(t, w.s.DecoupleIdentity(ctx, alice.ID, w.sso), port.ErrIdentityNotFound, "a method that is gone is reported")
}

func TestUserIdentity_UpsertReplacesTheLinkOfThatUserAndProvider(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	w.couple(t, alice, w.sso, "old-subject")
	login := time.Now()

	require.NoError(t, w.s.UpsertUserIdentity(ctx, w.tenant, w.partition, model.UserIdentity{ID: uuid.New(), UserProfileID: alice.ID, IdentityProviderID: w.sso, ExternalIdentityID: "new-subject", LoginCount: 9, LastLoginAt: &login}))

	got, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.sso, "new-subject")
	require.NoError(t, err)
	assert.Equal(t, 9, got.LoginCount)
	_, err = w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.sso, "old-subject")
	assert.ErrorIs(t, err, port.ErrIdentityNotFound, "the old subject no longer signs in")
	all, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.Len(t, all, 1, "one link per user and provider")
}

func TestUserIdentity_ALoginIsCountedAndTheLinkIsMadeOnTheFirstOne(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	firstAt := time.Now().Add(-time.Hour)
	secondAt := firstAt.Add(30 * time.Minute)

	require.NoError(t, w.s.TrackUserLogin(ctx, w.tenant, w.partition, alice.ID, w.sso, "subject-1", firstAt))
	first, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.sso, "subject-1")
	require.NoError(t, err, "the first login made the link")
	assert.Equal(t, 1, first.LoginCount)
	assert.True(t, firstAt.Equal(first.CoupledAt))

	require.NoError(t, w.s.TrackUserLogin(ctx, w.tenant, w.partition, alice.ID, w.sso, "subject-1", secondAt))

	second, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tenant, w.partition, w.sso, "subject-1")
	require.NoError(t, err)
	assert.Equal(t, first.ID, second.ID)
	assert.Equal(t, 2, second.LoginCount)
	require.NotNil(t, second.LastLoginAt)
	assert.True(t, secondAt.Equal(*second.LastLoginAt))
	assert.True(t, firstAt.Equal(second.CoupledAt), "the time it was first coupled does not move")
}

func TestPasswordCredential_IsStoredReplacedAndReadBack(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := w.user(t, w.tenant, "alice")
	cred := model.PasswordCredential{UserProfileID: alice.ID, IdentityProviderID: w.local, Argon2Hash: "hash-1"}

	require.NoError(t, w.s.SavePasswordCredential(ctx, cred))

	got, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tenant, w.partition, alice.ID, w.local)
	require.NoError(t, err)
	assert.Equal(t, "hash-1", got.Argon2Hash)
	got.Argon2Hash = "changed outside"
	again, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tenant, w.partition, alice.ID, w.local)
	require.NoError(t, err)
	assert.Equal(t, "hash-1", again.Argon2Hash, "what is returned is a copy")

	cred.Argon2Hash = "hash-2"
	require.NoError(t, w.s.SavePasswordCredential(ctx, cred), "saving again changes the password")
	again, err = w.s.GetPasswordCredentialByProfileID(ctx, w.tenant, w.partition, alice.ID, w.local)
	require.NoError(t, err)
	assert.Equal(t, "hash-2", again.Argon2Hash)

	_, err = w.s.GetPasswordCredentialByProfileID(ctx, w.tenant, w.partition, alice.ID, w.sso)
	assert.ErrorIs(t, err, port.ErrPasswordCredentialNotFound, "no password at that provider")
	_, err = w.s.GetPasswordCredentialByProfileID(ctx, w.tenant, w.partition, uuid.New(), w.local)
	assert.ErrorIs(t, err, port.ErrPasswordCredentialNotFound, "another user has none")
}

func TestPasswordCredential_FailedPasswordsAreCountedBlockedAndForgiven(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice, bob := w.user(t, w.tenant, "alice"), w.user(t, w.tenant, "bob")
	for _, u := range []model.UserProfile{alice, bob} {
		require.NoError(t, w.s.SavePasswordCredential(ctx, model.PasswordCredential{UserProfileID: u.ID, IdentityProviderID: w.local, Argon2Hash: "hash"}))
	}
	credentialOf := func(u model.UserProfile) *model.PasswordCredential {
		c, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tenant, w.partition, u.ID, w.local)
		require.NoError(t, err)
		return c
	}
	attempt := time.Now()
	blockedUntil := attempt.Add(15 * time.Minute)

	require.NoError(t, w.s.UpdatePasswordLockoutState(ctx, w.tenant, w.partition, alice.ID, w.local, 5, &attempt, &blockedUntil))

	got := credentialOf(alice)
	assert.Equal(t, 5, got.FailedVerificationCount)
	assert.True(t, got.IsBlocked(attempt))
	assert.False(t, got.IsBlocked(blockedUntil.Add(time.Second)), "the block ends by itself")
	assert.Zero(t, credentialOf(bob).FailedVerificationCount, "another user is not blocked by it")

	require.NoError(t, w.s.ResetPasswordCounters(ctx, w.tenant, w.partition, alice.ID, w.local))

	got = credentialOf(alice)
	assert.Zero(t, got.FailedVerificationCount)
	assert.Nil(t, got.BlockedUntil)

	missing := uuid.New()
	assert.ErrorIs(t, w.s.UpdatePasswordLockoutState(ctx, w.tenant, w.partition, missing, w.local, 1, &attempt, nil), port.ErrPasswordCredentialNotFound)
	assert.ErrorIs(t, w.s.ResetPasswordCounters(ctx, w.tenant, w.partition, missing, w.local), port.ErrPasswordCredentialNotFound)
}
