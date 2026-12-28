package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedUser(t *testing.T, s *PostgresStorage, tn seededTenant, username string) model.UserProfile {
	t.Helper()
	u := model.UserProfile{
		ID: uuid.New(), TenantID: tn.id, PartitionID: tn.partition, PreferredUsername: username,
		FirstName: username, Name: username, Email: username + "@example.com",
		LifecycleState: model.LifecycleActivated, CreatedAt: time.Now(),
	}
	require.NoError(t, s.SaveUserProfile(context.Background(), tn.id, tn.partition, u))
	return u
}

// The original query filtered on tenant and partition only and returned the first row, so every lookup returned
// the same user no matter which ID was asked for.
func TestIntegration_GetUserProfileByIDReturnsTheRequestedUser(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "users.example.com", false)
	alice, bob := seedUser(t, s, tn, "alice"), seedUser(t, s, tn, "bob")

	got, err := s.GetUserProfileByID(ctx, tn.id, tn.partition, bob.ID)
	require.NoError(t, err)
	assert.Equal(t, bob.ID, got.ID)
	assert.Equal(t, "bob", got.PreferredUsername)

	got, err = s.GetUserProfileByID(ctx, tn.id, tn.partition, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, alice.ID, got.ID)
	assert.False(t, got.CreatedAt.IsZero(), "timestamps are returned too")
}

func TestIntegration_GetUserProfileByIDUnknownOrForeignUser(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.users.example.com", false)
	b := seedTenant(t, s, "b.users.example.com", false)
	alice := seedUser(t, s, a, "alice")

	_, err := s.GetUserProfileByID(ctx, a.id, a.partition, uuid.New())
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound)

	_, err = s.GetUserProfileByID(ctx, b.id, b.partition, alice.ID)
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound, "another tenant cannot read this user")

	_, err = s.GetUserProfileByID(ctx, a.id, a.partition+999, alice.ID)
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound, "the partition is part of the lookup")
}

func TestIntegration_DeleteUserProfileReportsNotFoundAndStaysInsideTheTenant(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	a := seedTenant(t, s, "a.del.example.com", false)
	b := seedTenant(t, s, "b.del.example.com", false)
	alice := seedUser(t, s, a, "alice")

	assert.ErrorIs(t, s.DeleteUserProfile(ctx, b.id, b.partition, alice.ID), port.ErrUserProfileNotFound, "a foreign tenant deletes nothing")
	_, err := s.GetUserProfileByID(ctx, a.id, a.partition, alice.ID)
	require.NoError(t, err, "the user is still there")

	require.NoError(t, s.DeleteUserProfile(ctx, a.id, a.partition, alice.ID))
	assert.ErrorIs(t, s.DeleteUserProfile(ctx, a.id, a.partition, alice.ID), port.ErrUserProfileNotFound, "deleting twice reports not found")
}

// userWorld is a tenant with a second partition, so that what is scoped by partition can be seen to be.
type userWorld struct {
	s     *PostgresStorage
	tn    seededTenant
	other seededTenant // another tenant, to prove nothing crosses over
}

func newUserWorld(t *testing.T) userWorld {
	t.Helper()
	s := newIntegrationStorage(t)
	return userWorld{s: s, tn: seedTenant(t, s, "main.users.example.com", false), other: seedTenant(t, s, "other.users.example.com", false)}
}

// couple links a user to a provider the way a sign-in does.
func (w userWorld) couple(t *testing.T, u model.UserProfile, provider uuid.UUID, external string) model.UserIdentity {
	t.Helper()
	identity := model.UserIdentity{ID: uuid.New(), UserProfileID: u.ID, IdentityProviderID: provider, ExternalIdentityID: external, LoginCount: 3, CoupledAt: time.Now().Truncate(time.Microsecond)}
	require.NoError(t, w.s.UpsertUserIdentity(context.Background(), w.tn.id, w.tn.partition, identity))
	return identity
}

func TestIntegration_AUserProfileRoundTripsEveryField(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	in := model.UserProfile{
		ID: uuid.New(), PreferredUsername: "carol", FirstName: "Carol", LastName: "Danvers", Name: "Carol Danvers",
		Email: "carol@example.com", EmailVerified: true, LifecycleState: model.LifecycleInvited, Blocked: true,
	}
	require.NoError(t, w.s.SaveUserProfile(ctx, w.tn.id, w.tn.partition, in))

	lookups := map[string]func() (*model.UserProfile, error){
		"by ID": func() (*model.UserProfile, error) { return w.s.GetUserProfileByID(ctx, w.tn.id, w.tn.partition, in.ID) },
		"by username": func() (*model.UserProfile, error) {
			return w.s.GetUserProfileByPreferredUsername(ctx, w.tn.id, w.tn.partition, "carol")
		},
		"by email": func() (*model.UserProfile, error) {
			return w.s.GetUserProfileByEmail(ctx, w.tn.id, w.tn.partition, "carol@example.com")
		},
		"by email, the sign-in way": func() (*model.UserProfile, error) {
			return w.s.FindProfileByEmail(ctx, w.tn.id, w.tn.partition, "carol@example.com")
		},
		"by the alias of the partition": func() (*model.UserProfile, error) {
			parts, err := w.s.GetPartitions(ctx, w.tn.id)
			require.NoError(t, err)
			return w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.tn.id, parts[0].AliasName, in.ID)
		},
	}
	for name, lookup := range lookups {
		t.Run(name, func(t *testing.T) {
			got, err := lookup()

			require.NoError(t, err)
			assert.Equal(t, in.ID, got.ID)
			assert.Equal(t, w.tn.id, got.TenantID)
			assert.Equal(t, w.tn.partition, got.PartitionID)
			assert.Equal(t, "carol", got.PreferredUsername)
			assert.Equal(t, "Carol", got.FirstName)
			assert.Equal(t, "Danvers", got.LastName)
			assert.Equal(t, "Carol Danvers", got.Name)
			assert.Equal(t, "carol@example.com", got.Email)
			assert.True(t, got.EmailVerified)
			assert.True(t, got.Blocked)
			assert.Equal(t, model.LifecycleInvited, got.LifecycleState)
			assert.False(t, got.CreatedAt.IsZero())
		})
	}
}

func TestIntegration_ALookupOfAUserThatIsNotThereIsNotFound(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	parts, err := w.s.GetPartitions(ctx, w.tn.id)
	require.NoError(t, err)

	lookups := map[string]func() error{
		"username unknown": func() error {
			_, err := w.s.GetUserProfileByPreferredUsername(ctx, w.tn.id, w.tn.partition, "nobody")
			return err
		},
		"username, other tenant": func() error {
			_, err := w.s.GetUserProfileByPreferredUsername(ctx, w.other.id, w.other.partition, "alice")
			return err
		},
		"username, other partition": func() error {
			_, err := w.s.GetUserProfileByPreferredUsername(ctx, w.tn.id, w.tn.partition+999, "alice")
			return err
		},
		"email unknown": func() error {
			_, err := w.s.GetUserProfileByEmail(ctx, w.tn.id, w.tn.partition, "nobody@example.com")
			return err
		},
		"email, other tenant": func() error {
			_, err := w.s.GetUserProfileByEmail(ctx, w.other.id, w.other.partition, alice.Email)
			return err
		},
		"find by email unknown": func() error {
			_, err := w.s.FindProfileByEmail(ctx, w.tn.id, w.tn.partition, "nobody@example.com")
			return err
		},
		"find by email, other tenant": func() error {
			_, err := w.s.FindProfileByEmail(ctx, w.other.id, w.other.partition, alice.Email)
			return err
		},
		"alias unknown": func() error {
			_, err := w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.tn.id, "no-such-alias", alice.ID)
			return err
		},
		"alias, other tenant": func() error {
			_, err := w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.other.id, parts[0].AliasName, alice.ID)
			return err
		},
		"alias of another partition of the tenant": func() error {
			second, err := w.s.CreatePartition(ctx, w.tn.id, "Second", "second")
			require.NoError(t, err)
			_, err = w.s.GetUserProfileByIDAndPartitionAlias(ctx, w.tn.id, second.AliasName, alice.ID)
			return err
		},
	}
	for name, lookup := range lookups {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, lookup(), port.ErrUserProfileNotFound)
		})
	}
}

func TestIntegration_AUsernameOrAnEmailAddressIsUniqueInAPartitionOnly(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	first := seedUser(t, w.s, w.tn, "alice")
	clash := func(username, email string) error {
		return w.s.SaveUserProfile(ctx, w.tn.id, w.tn.partition, model.UserProfile{ID: uuid.New(), PreferredUsername: username, Email: email, LifecycleState: model.LifecycleActivated})
	}

	assert.ErrorIs(t, clash("alice", "other@example.com"), port.ErrUsernameAlreadyExists)
	assert.ErrorIs(t, clash("someone", first.Email), port.ErrEmailAlreadyExists)
	assert.ErrorIs(t, clash("alice", first.Email), port.ErrUsernameAlreadyExists, "when both clash, the username is what is named")

	parts, err := w.s.GetPartitions(ctx, w.tn.id)
	require.NoError(t, err)
	second, err := w.s.CreatePartition(ctx, w.tn.id, "Second", "second")
	require.NoError(t, err)
	require.NotEqual(t, parts[0].ID, second.ID)
	assert.NoError(t, w.s.SaveUserProfile(ctx, w.tn.id, second.ID, model.UserProfile{ID: uuid.New(), PreferredUsername: "alice", Email: first.Email, LifecycleState: model.LifecycleActivated}),
		"the same username and email in another partition of the tenant is another person")
	assert.NoError(t, w.s.SaveUserProfile(ctx, w.other.id, w.other.partition, model.UserProfile{ID: uuid.New(), PreferredUsername: "alice", Email: first.Email, LifecycleState: model.LifecycleActivated}),
		"and so is the same in another tenant")
}

func TestIntegration_UsersAreListedByUsernameWithinTheirPartitionOnly(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	for _, name := range []string{"carol", "alice", "bob"} {
		seedUser(t, w.s, w.tn, name)
	}
	seedUser(t, w.s, w.other, "mallory")
	second, err := w.s.CreatePartition(ctx, w.tn.id, "Second", "second")
	require.NoError(t, err)
	require.NoError(t, w.s.SaveUserProfile(ctx, w.tn.id, second.ID, model.UserProfile{ID: uuid.New(), PreferredUsername: "dave", Email: "dave@example.com", LifecycleState: model.LifecycleActivated}))

	got, err := w.s.GetUserProfilesByTenant(ctx, w.tn.id, w.tn.partition)

	require.NoError(t, err)
	names := make([]string, 0, len(got))
	for _, u := range got {
		names = append(names, u.PreferredUsername)
	}
	assert.Equal(t, []string{"alice", "bob", "carol"}, names, "alphabetical, and neither the other partition nor the other tenant")

	none, err := w.s.GetUserProfilesByTenant(ctx, w.tn.id, w.tn.partition+999)
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestIntegration_AUserIsUpdatedInItsOwnPartitionAndTenantOnly(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	changed := alice
	changed.PreferredUsername, changed.Email, changed.FirstName, changed.LastName, changed.Name = "alicia", "alicia@example.com", "Alicia", "Keys", "Alicia Keys"
	changed.EmailVerified, changed.Blocked, changed.LifecycleState = true, true, model.LifecycleDeactivated

	require.NoError(t, w.s.UpdateUserProfile(ctx, w.other.id, w.other.partition, changed), "another tenant changes nothing, and is not told")
	require.NoError(t, w.s.UpdateUserProfile(ctx, w.tn.id, w.tn.partition+999, changed))
	still, err := w.s.GetUserProfileByID(ctx, w.tn.id, w.tn.partition, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alice", still.PreferredUsername, "neither wrong scope touched the user")

	require.NoError(t, w.s.UpdateUserProfile(ctx, w.tn.id, w.tn.partition, changed))

	got, err := w.s.GetUserProfileByID(ctx, w.tn.id, w.tn.partition, alice.ID)
	require.NoError(t, err)
	assert.Equal(t, "alicia", got.PreferredUsername)
	assert.Equal(t, "alicia@example.com", got.Email)
	assert.Equal(t, "Alicia Keys", got.Name)
	assert.True(t, got.EmailVerified)
	assert.True(t, got.Blocked)
	assert.Equal(t, model.LifecycleDeactivated, got.LifecycleState)
}

func TestIntegration_AnIdentityIsFoundByEveryWayASignInNamesIt(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	linked := w.couple(t, alice, w.tn.ssoIDP, "sub-alice-at-corp")
	w.couple(t, seedUser(t, w.s, w.tn, "bob"), w.tn.ssoIDP, "sub-bob-at-corp")
	local := w.couple(t, alice, w.tn.localIDP, "alice")

	byExternal, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "sub-alice-at-corp")
	require.NoError(t, err)
	assert.Equal(t, linked.ID, byExternal.ID)
	assert.Equal(t, alice.ID, byExternal.UserProfileID)
	assert.Equal(t, w.tn.ssoIDP, byExternal.IdentityProviderID)
	assert.Equal(t, 3, byExternal.LoginCount)
	assert.Nil(t, byExternal.LastLoginAt)
	assert.WithinDuration(t, linked.CoupledAt, byExternal.CoupledAt, time.Second)

	for _, identifier := range []string{"alice", "ALICE", " alice ", alice.Email, "Alice@Example.com"} {
		byName, err := w.s.GetUserIdentityByIdentifier(ctx, w.tn.id, w.tn.partition, w.tn.localIDP, identifier)
		require.NoError(t, err, "%q", identifier)
		assert.Equal(t, local.ID, byName.ID, "%q finds the identity of the user at that provider, whatever its case", identifier)
		assert.Equal(t, alice.ID, byName.UserProfileID)
	}

}

func TestIntegration_AnIdentityIsNotFoundOutsideItsTenantPartitionAndProvider(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.localIDP, "alice")

	misses := map[string]func() error{
		"external ID unknown": func() error {
			_, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.localIDP, "nobody")
			return err
		},
		"external ID, other tenant": func() error {
			_, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.other.id, w.other.partition, w.other.localIDP, "alice")
			return err
		},
		"external ID, other provider": func() error {
			_, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "alice")
			return err
		},
		"identifier unknown": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.tn.id, w.tn.partition, w.tn.localIDP, "nobody")
			return err
		},
		"identifier, other tenant": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.other.id, w.other.partition, w.tn.localIDP, "alice")
			return err
		},
		"identifier, other provider": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "alice")
			return err
		},
		"identifier, other partition": func() error {
			_, err := w.s.GetUserIdentityByIdentifier(ctx, w.tn.id, w.tn.partition+999, w.tn.localIDP, "alice")
			return err
		},
	}
	for name, miss := range misses {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, miss(), port.ErrIdentityNotFound)
		})
	}

}

func TestIntegration_TheIdentitiesOfAUserAreListedAndCanBeDecoupled(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.localIDP, "alice")
	w.couple(t, alice, w.tn.ssoIDP, "alice-at-corp")
	w.couple(t, seedUser(t, w.s, w.tn, "bob"), w.tn.ssoIDP, "bob-at-corp")

	scoped, err := w.s.GetUserIdentitiesByProfileID(ctx, w.tn.id, w.tn.partition, alice.ID)
	require.NoError(t, err)
	assert.Len(t, scoped, 2)
	for _, i := range scoped {
		assert.Equal(t, alice.ID, i.UserProfileID, "only the identities of this user")
	}
	wrongScope, err := w.s.GetUserIdentitiesByProfileID(ctx, w.other.id, w.tn.partition, alice.ID)
	require.NoError(t, err)
	assert.Empty(t, wrongScope, "another tenant sees no identity of this user")

	all, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []uuid.UUID{w.tn.localIDP, w.tn.ssoIDP}, []uuid.UUID{all[0].IdentityProviderID, all[1].IdentityProviderID})

	require.NoError(t, w.s.DecoupleIdentity(ctx, alice.ID, w.tn.ssoIDP))

	left, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, w.tn.localIDP, left[0].IdentityProviderID, "the other sign-in method stays")
	assert.NoError(t, w.s.DecoupleIdentity(ctx, alice.ID, w.tn.ssoIDP), "decoupling a method that is gone is not an error")
}

func TestIntegration_UpsertingAnIdentityReplacesTheLinkOfThatUserAndProvider(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	first := w.couple(t, alice, w.tn.ssoIDP, "old-subject")
	login := time.Now().Add(-time.Minute).Truncate(time.Microsecond)

	replacement := model.UserIdentity{ID: uuid.New(), UserProfileID: alice.ID, IdentityProviderID: w.tn.ssoIDP, ExternalIdentityID: "new-subject", LoginCount: 9, LastLoginAt: &login, CoupledAt: first.CoupledAt}
	require.NoError(t, w.s.UpsertUserIdentity(ctx, w.tn.id, w.tn.partition, replacement))

	got, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "new-subject")
	require.NoError(t, err)
	assert.Equal(t, first.ID, got.ID, "the row keeps the ID it was made with")
	assert.Equal(t, 9, got.LoginCount)
	require.NotNil(t, got.LastLoginAt)
	assert.WithinDuration(t, login, *got.LastLoginAt, time.Second)
	_, err = w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "old-subject")
	assert.ErrorIs(t, err, port.ErrIdentityNotFound, "the old subject no longer signs in")
	all, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.Len(t, all, 1, "one link per user and provider")
}

func TestIntegration_ALoginIsCountedAndTheLinkIsMadeOnTheFirstOne(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	firstAt := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	secondAt := firstAt.Add(30 * time.Minute)

	require.NoError(t, w.s.TrackUserLogin(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.ssoIDP, "subject-1", firstAt))
	first, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "subject-1")
	require.NoError(t, err, "the first login made the link")
	assert.Equal(t, 1, first.LoginCount)
	assert.WithinDuration(t, firstAt, first.CoupledAt, time.Second)

	require.NoError(t, w.s.TrackUserLogin(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.ssoIDP, "subject-1", secondAt))

	second, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.ssoIDP, "subject-1")
	require.NoError(t, err)
	assert.Equal(t, first.ID, second.ID)
	assert.Equal(t, 2, second.LoginCount)
	require.NotNil(t, second.LastLoginAt)
	assert.WithinDuration(t, secondAt, *second.LastLoginAt, time.Second)
	assert.WithinDuration(t, firstAt, second.CoupledAt, time.Second, "the time it was first coupled does not move")
}

// Logins of the same user at the same moment must each be counted: the count is added in the database, not read and written.
func TestIntegration_LoginsAtTheSameMomentAreAllCounted(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	require.NoError(t, w.s.TrackUserLogin(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP, "alice", time.Now()))
	const logins = 12

	var wg sync.WaitGroup
	for range logins {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, w.s.TrackUserLogin(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP, "alice", time.Now()))
		}()
	}
	wg.Wait()

	got, err := w.s.GetUserIdentityByProviderAndExternalID(ctx, w.tn.id, w.tn.partition, w.tn.localIDP, "alice")
	require.NoError(t, err)
	assert.Equal(t, logins+1, got.LoginCount)
}

func TestIntegration_APasswordIsStoredReplacedAndReadBackInItsScope(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	cred := model.PasswordCredential{UserProfileID: alice.ID, IdentityProviderID: w.tn.localIDP, Argon2Hash: "hash-1"}

	require.NoError(t, w.s.SavePasswordCredential(ctx, cred))

	got, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP)
	require.NoError(t, err)
	assert.Equal(t, "hash-1", got.Argon2Hash)
	assert.Equal(t, alice.ID, got.UserProfileID)
	assert.Equal(t, w.tn.localIDP, got.IdentityProviderID)
	assert.Zero(t, got.FailedVerificationCount)
	assert.Nil(t, got.LastVerificationAttempt)
	assert.Nil(t, got.BlockedUntil)
	assert.False(t, got.CreatedAt.IsZero())

	unscoped, err := w.s.GetPasswordCredential(ctx, alice.ID, w.tn.localIDP)
	require.NoError(t, err)
	assert.Equal(t, "hash-1", unscoped.Argon2Hash)

	cred.Argon2Hash = "hash-2"
	require.NoError(t, w.s.SavePasswordCredential(ctx, cred), "saving again changes the password and does not add a second one")
	got, err = w.s.GetPasswordCredentialByProfileID(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP)
	require.NoError(t, err)
	assert.Equal(t, "hash-2", got.Argon2Hash)

	misses := map[string]func() error{
		"no password at that provider": func() error {
			_, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.ssoIDP)
			return err
		},
		"another user": func() error {
			_, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tn.id, w.tn.partition, uuid.New(), w.tn.localIDP)
			return err
		},
		"another tenant": func() error {
			_, err := w.s.GetPasswordCredentialByProfileID(ctx, w.other.id, w.other.partition, alice.ID, w.tn.localIDP)
			return err
		},
		"another partition": func() error {
			_, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tn.id, w.tn.partition+999, alice.ID, w.tn.localIDP)
			return err
		},
		"unscoped, no password": func() error { _, err := w.s.GetPasswordCredential(ctx, alice.ID, w.tn.ssoIDP); return err },
	}
	for name, miss := range misses {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, miss(), port.ErrPasswordCredentialNotFound)
		})
	}
}

func TestIntegration_FailedPasswordsAreCountedBlockedAndForgiven(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice, bob := seedUser(t, w.s, w.tn, "alice"), seedUser(t, w.s, w.tn, "bob")
	for _, u := range []model.UserProfile{alice, bob} {
		require.NoError(t, w.s.SavePasswordCredential(ctx, model.PasswordCredential{UserProfileID: u.ID, IdentityProviderID: w.tn.localIDP, Argon2Hash: "hash"}))
	}
	credentialOf := func(u model.UserProfile) *model.PasswordCredential {
		c, err := w.s.GetPasswordCredentialByProfileID(ctx, w.tn.id, w.tn.partition, u.ID, w.tn.localIDP)
		require.NoError(t, err)
		return c
	}
	attempt := time.Now().Truncate(time.Microsecond)
	blockedUntil := attempt.Add(15 * time.Minute)

	require.NoError(t, w.s.UpdatePasswordLockoutState(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP, 5, &attempt, &blockedUntil))

	got := credentialOf(alice)
	assert.Equal(t, 5, got.FailedVerificationCount)
	require.NotNil(t, got.LastVerificationAttempt)
	assert.WithinDuration(t, attempt, *got.LastVerificationAttempt, time.Second)
	require.NotNil(t, got.BlockedUntil)
	assert.WithinDuration(t, blockedUntil, *got.BlockedUntil, time.Second)
	assert.True(t, got.IsBlocked(attempt))
	assert.False(t, got.IsBlocked(blockedUntil.Add(time.Second)), "the block ends by itself")
	assert.Zero(t, credentialOf(bob).FailedVerificationCount, "another user is not blocked by it")

	require.NoError(t, w.s.ResetPasswordCounters(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP))

	got = credentialOf(alice)
	assert.Zero(t, got.FailedVerificationCount)
	assert.Nil(t, got.BlockedUntil)
	assert.False(t, got.IsBlocked(attempt))

	require.NoError(t, w.s.UpdatePasswordLockoutState(ctx, w.tn.id, w.tn.partition, alice.ID, w.tn.localIDP, 1, &attempt, nil))
	assert.Nil(t, credentialOf(alice).BlockedUntil, "a failure that does not block leaves no block")
}

func TestIntegration_ADeletedUserTakesItsPasswordAndLinksWithIt(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.localIDP, "alice")
	require.NoError(t, w.s.SavePasswordCredential(ctx, model.PasswordCredential{UserProfileID: alice.ID, IdentityProviderID: w.tn.localIDP, Argon2Hash: "hash"}))

	require.NoError(t, w.s.DeleteUserProfile(ctx, w.tn.id, w.tn.partition, alice.ID))

	_, err := w.s.GetPasswordCredential(ctx, alice.ID, w.tn.localIDP)
	assert.ErrorIs(t, err, port.ErrPasswordCredentialNotFound, "no password of a user that is gone is left behind")
	identities, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.Empty(t, identities, "nor a link")
}

// Removing a sign-in method is two writes, the link and what the user was granted through it, and the service makes them
// one step with InTransaction. That only holds if both writes go through the handle of the transaction.

func TestIntegration_ADecoupleThatFailsLaterLeavesTheLinkAndTheGrantsAlone(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.ssoIDP, "alice-corp")
	w.couple(t, alice, w.tn.localIDP, "alice-local")
	rt := storedRefreshToken(w.tn, "rt-corp")
	rt.Subject, rt.IdentityProviderID = alice.ID.String(), w.tn.ssoIDP
	require.NoError(t, w.s.SaveRefreshToken(ctx, rt))

	err := w.s.InTransaction(ctx, func(repo port.Storage) error {
		require.NoError(t, repo.(port.AdminStorage).DecoupleIdentity(ctx, alice.ID, w.tn.ssoIDP))
		require.NoError(t, repo.RevokeProviderGrants(ctx, w.tn.id, alice.ID.String(), w.tn.ssoIDP))
		return errDeliveryFailed
	})

	require.ErrorIs(t, err, errDeliveryFailed)
	links, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	assert.Len(t, links, 2, "the link is back")
	_, err = w.s.GetRefreshToken(ctx, "rt-corp")
	assert.NoError(t, err, "and so is the refresh token")
}

func TestIntegration_ADecoupleThatSucceedsRemovesTheLinkAndTheGrantsTogether(t *testing.T) {
	w := newUserWorld(t)
	ctx := context.Background()
	alice := seedUser(t, w.s, w.tn, "alice")
	w.couple(t, alice, w.tn.ssoIDP, "alice-corp")
	w.couple(t, alice, w.tn.localIDP, "alice-local")
	code := model.AuthorizationCodeSession{
		Code: "code-corp", TenantID: w.tn.id, ClientID: "shop", Subject: alice.ID.String(), Scopes: []string{"openid"},
		RedirectURI: "https://a.example.com/cb", ExpiresAt: time.Now().Add(time.Hour), IdentityProviderID: w.tn.ssoIDP,
	}
	require.NoError(t, w.s.SaveAuthSession(ctx, code))

	err := w.s.InTransaction(ctx, func(repo port.Storage) error {
		if err := repo.(port.AdminStorage).DecoupleIdentity(ctx, alice.ID, w.tn.ssoIDP); err != nil {
			return err
		}
		return repo.RevokeProviderGrants(ctx, w.tn.id, alice.ID.String(), w.tn.ssoIDP)
	})

	require.NoError(t, err)
	links, err := w.s.GetUserIdentities(ctx, alice.ID)
	require.NoError(t, err)
	require.Len(t, links, 1)
	assert.Equal(t, w.tn.localIDP, links[0].IdentityProviderID)
	_, err = w.s.GetAndConsumeAuthSession(ctx, w.tn.id, "code-corp")
	assert.ErrorIs(t, err, port.ErrSessionNotFound, "the code of the removed provider is gone")
}
