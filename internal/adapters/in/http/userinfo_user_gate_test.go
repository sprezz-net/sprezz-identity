package http

import (
	"context"
	"net/http"
	"testing"

	"sprezz-identity/internal/domain/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (w *userinfoWorld) change(t *testing.T, change func(*model.UserProfile)) {
	t.Helper()
	user := w.profile
	change(&user)
	require.NoError(t, w.storage.UpdateUserProfile(context.Background(), w.tenant.ID, w.profile.PartitionID, user))
}

// The token that was good stops at the userinfo endpoint when the user is blocked, and is good again when they are unblocked.
func TestUserInfoEndToEnd_ABlockedUserIsRefusedAtOnceAndNotAtTheExpiryOfTheToken(t *testing.T) {
	w := newUserinfoWorld(t)
	require.Equal(t, http.StatusOK, w.userinfo(userinfoHost, "token-of-this-tenant").Code)

	w.change(t, func(u *model.UserProfile) { u.Blocked = true })
	rec := w.userinfo(userinfoHost, "token-of-this-tenant")

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
	assert.NotContains(t, rec.Body.String(), "ada@example.com", "no claim of a blocked user is given")

	w.change(t, func(*model.UserProfile) {})
	assert.Equal(t, http.StatusOK, w.userinfo(userinfoHost, "token-of-this-tenant").Code)
}

func TestUserInfoEndToEnd_ADeletedUserIsRefused(t *testing.T) {
	w := newUserinfoWorld(t)
	require.NoError(t, w.storage.DeleteUserProfile(context.Background(), w.tenant.ID, w.profile.PartitionID, w.subject))

	assert.Equal(t, http.StatusUnauthorized, w.userinfo(userinfoHost, "token-of-this-tenant").Code)
}
