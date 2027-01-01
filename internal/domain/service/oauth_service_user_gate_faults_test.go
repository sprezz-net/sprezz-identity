package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The server that cannot read what it needs does not say a token is active, and does not say it is not.
func TestUserGate_AFaultOfTheStorageIsAnErrorAndNeverAnAnswer(t *testing.T) {
	cases := map[string]func(*faultyStorage){
		"the revocation list": func(f *faultyStorage) { f.revokedErr = errStorageDown },
		"the user":            func(f *faultyStorage) { f.userErr = errStorageDown },
		"the tenant":          func(f *faultyStorage) { f.tenantErr = errStorageDown },
	}
	for name, fail := range cases {
		t.Run(name, func(t *testing.T) {
			w, faulty, token := gatedWorld(t)
			sink := &recordingEvent{}
			w.svc.event = sink
			fail(faulty)

			got, err := w.introspect(token, true)
			assert.Nil(t, got)
			require.ErrorIs(t, err, port.ErrTemporarilyUnavailable)
			assert.ErrorIs(t, err, errStorageDown)
			assert.Empty(t, sink.ofTypeIn(model.IntrospectTokenCalledEvent), "it was not answered")
			assert.Empty(t, sink.ofTypeIn(model.IntrospectTokenFailedEvent), "it was not refused")

			err = w.userInfoWith("Bearer " + token)
			require.ErrorIs(t, err, port.ErrTemporarilyUnavailable)
			assert.NotErrorIs(t, err, port.ErrInvalidGrant, "it is not the refusal of a token")
			assert.Empty(t, sink.ofTypeIn(model.UserInfoRequestFailedEvent))
		})
	}
}

// A tenant that is gone or switched off is still an answer: the token is inactive.
func TestUserGate_ATenantThatIsSwitchedOffOrGoneMakesTheTokenInactive(t *testing.T) {
	for name, err := range map[string]error{"inactive": port.ErrTenantInactive, "gone": port.ErrTenantNotFound} {
		t.Run(name, func(t *testing.T) {
			w, faulty, token := gatedWorld(t)
			faulty.tenantErr = err

			got, gotErr := w.introspect(token, true)

			require.NoError(t, gotErr)
			assert.False(t, got.Active)
		})
	}
}

func TestUserGate_UserInfoOfAUserWhoMayNotSignInIsRefusedWithTheCause(t *testing.T) {
	for name, change := range usersWhoMayNotSignIn {
		t.Run(name, func(t *testing.T) {
			w, _, token := gatedWorld(t)
			sink := &recordingEvent{}
			w.svc.event = sink
			w.setUser(change)

			err := w.userInfoWith("Bearer " + token)

			require.ErrorIs(t, err, port.ErrInvalidGrant)
			event := sink.only(t, model.UserInfoRequestFailedEvent)
			assert.Equal(t, userInfoUserNotAllowed, event.Reason)
			assert.Equal(t, w.userID.String(), event.Target.ID)
			assert.Empty(t, sink.ofTypeIn(model.UserInfoRequestCalledEvent), "no claims were given")
		})
	}
}

func TestUserGate_UserInfoOfADeletedUserIsRefused(t *testing.T) {
	w, _, token := gatedWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	require.NoError(t, w.storage.DeleteUserProfile(context.Background(), w.tenant.ID, w.partition.ID, w.userID))

	err := w.userInfoWith("Bearer " + token)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.Equal(t, userInfoUserNotFound, sink.only(t, model.UserInfoRequestFailedEvent).Reason)
}

// The user is both the gate and the source of the claims, and is read once for a request.
func TestUserGate_UserInfoReadsTheUserOnceAndAnswersAnActiveUser(t *testing.T) {
	w, faulty, token := gatedWorld(t)
	faulty.userReads = 0

	claims, err := w.svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{
		TenantID: w.tenant.ID, AuthorizationHeader: "Bearer " + token, HTTPMethod: "GET",
	})

	require.NoError(t, err)
	assert.Equal(t, w.userID.String(), claims.Subject)
	assert.Equal(t, 1, faulty.userReads)
}

// What the refresh grant does with the same gate: a read that fails is not a blocked account.
func TestUserGate_RefreshOfAUserThatCannotBeReadIsAFaultAndNotARefusal(t *testing.T) {
	w := newRefreshWorld(t)
	w.setUser(func(*model.UserProfile) {})
	first := w.signIn("openid", "offline_access")
	w.svc.storage = &faultyStorage{Storage: w.svc.storage, userErr: errStorageDown}

	_, err := w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, errStorageDown)
	assert.NotErrorIs(t, err, port.ErrInvalidGrant)
}

// The revocation endpoint does not take a failed read of the list for "not revoked" either: the client is told to retry.
func TestUserGate_RevocationWithAListThatCannotBeReadIsAFault(t *testing.T) {
	w, faulty, token := gatedWorld(t)
	faulty.revokedErr = errStorageDown

	err := w.svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, TokenString: token,
	})

	require.Error(t, err)
	assert.ErrorIs(t, err, errStorageDown)
	assert.NotErrorIs(t, err, port.ErrInvalidClient)
	assert.NotErrorIs(t, err, port.ErrInvalidRequest)
}
