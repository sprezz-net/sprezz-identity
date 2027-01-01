package service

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

var errStorageDown = errors.New("the database is down")

// faultyStorage fails the reads that the gate on an access token depends on, and counts the reads of the user.
type faultyStorage struct {
	port.Storage
	revokedErr, userErr, tenantErr error
	userReads                      int
}

func (f *faultyStorage) IsTokenRevoked(ctx context.Context, id string) (bool, error) {
	if f.revokedErr != nil {
		return false, f.revokedErr
	}
	return f.Storage.IsTokenRevoked(ctx, id)
}

func (f *faultyStorage) ResolveTenantByUUID(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
	if f.tenantErr != nil {
		return nil, f.tenantErr
	}
	return f.Storage.ResolveTenantByUUID(ctx, id)
}

func (f *faultyStorage) GetUserProfileByIDAndPartitionAlias(ctx context.Context, tenantID uuid.UUID, alias string, id uuid.UUID) (*model.UserProfile, error) {
	f.userReads++
	if f.userErr != nil {
		return nil, f.userErr
	}
	return f.Storage.GetUserProfileByIDAndPartitionAlias(ctx, tenantID, alias, id)
}

// gatedWorld is a signed-in user with an access token, and a storage that can be made to fail.
func gatedWorld(t *testing.T) (*refreshWorld, *faultyStorage, string) {
	t.Helper()
	w := newRefreshWorld(t)
	w.setUser(func(*model.UserProfile) {})
	faulty := &faultyStorage{Storage: w.svc.storage}
	w.svc.storage = faulty
	return w, faulty, w.signIn("openid", "email").AccessToken
}

var usersWhoMayNotSignIn = map[string]func(*model.UserProfile){
	"blocked":              func(u *model.UserProfile) { u.Blocked = true },
	"deactivated":          func(u *model.UserProfile) { u.LifecycleState = model.LifecycleDeactivated },
	"not activated":        func(u *model.UserProfile) { u.LifecycleState = model.LifecycleCreated },
	"waiting for approval": func(u *model.UserProfile) { u.LifecycleState = model.LifecycleRequested },
}

// An access token is stateless, so it used to work until it expired, whatever happened to the user. Now a user who may not sign in
// has no active token, and the token is the same one again when the account is given back: nothing was revoked.
func TestUserGate_IntrospectionOfAUserWhoMayNotSignInIsInactive(t *testing.T) {
	for name, change := range usersWhoMayNotSignIn {
		t.Run(name, func(t *testing.T) {
			w, _, token := gatedWorld(t)
			require.True(t, w.active(token))

			w.setUser(change)
			got, err := w.introspect(token, true)
			require.NoError(t, err)
			assert.False(t, got.Active)
			assert.Empty(t, got.Subject, "an inactive answer says nothing else")

			w.setUser(func(*model.UserProfile) {})
			assert.True(t, w.active(token), "the account given back has its token again")
		})
	}
}

func TestUserGate_IntrospectionOfADeletedUserIsInactive(t *testing.T) {
	w, _, token := gatedWorld(t)

	require.NoError(t, w.storage.DeleteUserProfile(context.Background(), w.tenant.ID, w.partition.ID, w.userID))

	assert.False(t, w.active(token))
}

func TestUserGate_EndingTheAccessOfAUserEndsTheirAccessTokenAsWell(t *testing.T) {
	w, _, token := gatedWorld(t)
	w.setUser(func(u *model.UserProfile) { u.Blocked = true })
	require.NoError(t, w.storage.RevokeUserAccess(context.Background(), w.tenant.ID, w.userID))

	assert.False(t, w.active(token))
}

// A token that is not a user's has no account to gate, and costs no read of one.
func TestUserGate_ATokenThatIsNotAUsersIsNotGated(t *testing.T) {
	w := newRefreshWorld(t)
	faulty := &faultyStorage{Storage: w.svc.storage, userErr: errStorageDown}
	w.svc.storage = faulty

	for name, token := range map[string]*model.IntrospectionResponse{
		"a client":               {Active: true, Subject: "some-client", PartitionAlias: ""},
		"no partition":           {Active: true, Subject: uuid.NewString()},
		"a subject with no uuid": {Active: true, Subject: "some-client", PartitionAlias: "p"},
	} {
		cause, err := w.svc.gateTokenUser(context.Background(), w.tenant.ID, token)
		assert.NoError(t, err, name)
		assert.Equal(t, causeActive, cause, name)
	}
	assert.Zero(t, faulty.userReads)
}
