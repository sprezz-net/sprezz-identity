package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refresh token outlives the password and the block: a user who may no longer sign in must not get new tokens with it, and the
// refusal must not spend the token, so it works again if the account is given back.
func TestRefresh_AUserWhoMayNotSignInGetsNoNewTokens(t *testing.T) {
	cases := map[string]struct {
		change func(*model.UserProfile)
		reason error
	}{
		"not activated":        {func(u *model.UserProfile) { u.LifecycleState = model.LifecycleCreated }, model.ErrAccountNotActivated},
		"blocked":              {func(u *model.UserProfile) { u.Blocked = true }, model.ErrAccountBlocked},
		"deactivated":          {func(u *model.UserProfile) { u.LifecycleState = model.LifecycleDeactivated }, model.ErrAccountDeactivated},
		"waiting for approval": {func(u *model.UserProfile) { u.LifecycleState = model.LifecycleRequested }, model.ErrAccountApprovalPending},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newRefreshWorld(t)
			first := w.signIn("openid", "offline_access")
			w.setUser(tc.change)

			_, err := w.refresh(first.RefreshToken)

			require.ErrorIs(t, err, port.ErrInvalidGrant)
			assert.ErrorIs(t, err, tc.reason)

			w.setUser(func(*model.UserProfile) {})
			_, err = w.refresh(first.RefreshToken)
			assert.NoError(t, err, "the refused request did not use the token, so the account given back can use it")
		})
	}
}

// A user who was deleted has no refresh tokens left in a real store, but a token that outlived them is refused all the same.
func TestRefresh_ADeletedUserGetsNoNewTokens(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	require.NoError(t, w.storage.DeleteUserProfile(context.Background(), w.tenant.ID, w.partition.ID, w.userID))

	_, err := w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "no longer exists")
}

// Ending the access of a user takes their refresh tokens with it: the next refresh is an unknown token.
func TestRefresh_EndingTheAccessOfAUserEndsTheirRefreshTokens(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")

	require.NoError(t, w.storage.RevokeUserAccess(context.Background(), w.tenant.ID, w.userID))

	_, err := w.refresh(first.RefreshToken)
	assert.ErrorIs(t, err, port.ErrInvalidGrant)
}
