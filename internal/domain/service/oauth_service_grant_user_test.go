package service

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

// tradeCodeOf stores the code that a sign-in leaves behind for the user of the world, with these scopes, and trades it.
func (w *refreshWorld) tradeCodeOf(subject string, scopes ...string) (string, *model.TokenSetResponse, error) {
	w.t.Helper()
	code := uuid.NewString()
	require.NoError(w.t, w.storage.SaveAuthSession(context.Background(), model.AuthorizationCodeSession{
		Code: code, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: subject,
		RedirectURI: "https://app.example.com/cb", Scopes: scopes, ExpiresAt: w.clock.Now().Add(time.Minute), SessionID: uuid.NewString(),
	}))
	tokens, err := w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
		Code: code, TenantID: w.tenant.ID, ClientID: refreshTestClient,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
	return code, tokens, err
}

// A code is redeemed after the sign-in that made it, and the user can be blocked or deleted in between. The gate of every other way
// in is applied when the tokens are issued, with or without openid, and nothing is issued to somebody who may not sign in.
func TestGrantUser_ACodeIsRefusedForAUserWhoMayNoLongerSignIn(t *testing.T) {
	for name, change := range usersWhoMayNotSignIn {
		for _, scopes := range [][]string{{"openid"}, {"api.read"}} {
			t.Run(name+" "+scopes[0], func(t *testing.T) {
				w := newRefreshWorld(t)
				w.setUser(change)

				_, tokens, err := w.tradeCodeOf(w.userID.String(), scopes...)

				assert.Nil(t, tokens)
				require.ErrorIs(t, err, port.ErrInvalidGrant)
				assert.ErrorIs(t, err, errUserNotAllowed)
			})
		}
	}
}

func TestGrantUser_ACodeIsRefusedForAUserWhoWasDeleted(t *testing.T) {
	w := newRefreshWorld(t)
	w.ensureUser()
	require.NoError(t, w.storage.DeleteUserProfile(context.Background(), w.tenant.ID, w.partition.ID, w.userID))

	_, tokens, err := w.tradeCodeOf(w.userID.String(), "api.read")

	assert.Nil(t, tokens)
	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "no longer exists")
}

// A refused redemption spends the code, as any failed one does, and leaves no refresh token behind.
func TestGrantUser_ARefusedCodeIsSpentAndLeavesNoRefreshTokenBehind(t *testing.T) {
	w := newRefreshWorld(t)
	w.setUser(func(u *model.UserProfile) { u.Blocked = true })

	code, _, err := w.tradeCodeOf(w.userID.String(), "openid", "offline_access")
	require.ErrorIs(t, err, port.ErrInvalidGrant)

	_, gone := w.storage.GetAndConsumeAuthSession(context.Background(), w.tenant.ID, code)
	assert.Error(t, gone, "the code is spent")
	w.setUser(func(*model.UserProfile) {})
	_, retried := w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
		Code: code, TenantID: w.tenant.ID, ClientID: refreshTestClient,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
	assert.ErrorIs(t, retried, port.ErrInvalidGrant, "and it does not work again when the account is given back")
}

// A code whose subject is not a user is not somebody who can be looked at, so it gets nothing.
func TestGrantUser_ACodeWhoseSubjectIsNotAUserIsRefused(t *testing.T) {
	w := newRefreshWorld(t)

	_, tokens, err := w.tradeCodeOf("not-a-uuid", "openid")

	assert.Nil(t, tokens)
	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "not a user")
}

// A fault of the storage is a fault of the server: no tokens, and not the answer for a blocked account.
func TestGrantUser_AFaultWhileReadingTheUserIsNoRefusal(t *testing.T) {
	w := newRefreshWorld(t)
	w.ensureUser()
	w.svc.storage = &faultyStorage{Storage: w.svc.storage, userErr: errStorageDown}

	_, tokens, err := w.tradeCodeOf(w.userID.String(), "openid")

	assert.Nil(t, tokens)
	require.ErrorIs(t, err, errStorageDown)
	assert.NotErrorIs(t, err, port.ErrInvalidGrant)
}

// An activated user still gets the tokens, and the ID token says who they are.
func TestGrantUser_AnActivatedUserGetsAnIDTokenWithTheirClaims(t *testing.T) {
	w := newRefreshWorld(t)
	w.setUser(func(u *model.UserProfile) { u.Name, u.EmailVerified = "Refreshing Robin", true })

	_, tokens, err := w.tradeCodeOf(w.userID.String(), "openid", "profile", "email")

	require.NoError(t, err)
	claims := claimsOf(t, tokens.IDToken)
	assert.Equal(t, "refresher@example.com", claims["email"])
	assert.Equal(t, "Refreshing Robin", claims["name"])
	assert.Equal(t, true, claims["email_verified"])
}

// The user is read once for each grant that has one, and not again by the minting.
func TestGrantUser_TheUserIsReadOncePerGrant(t *testing.T) {
	w := newRefreshWorld(t)
	w.ensureUser()
	faulty := &faultyStorage{Storage: w.svc.storage}
	w.svc.storage = faulty

	faulty.userReads = 0
	_, _, err := w.tradeCodeOf(w.userID.String(), "openid", "offline_access")
	require.NoError(t, err)
	assert.Equal(t, 1, faulty.userReads, "authorization code")

	first := w.signIn("openid", "offline_access")
	faulty.userReads = 0
	_, err = w.refresh(first.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, 1, faulty.userReads, "refresh token")
}

// The same for the exchange: the user was found by the provider's subject, and is not read again.
func TestGrantUser_AnExchangeDoesNotReadTheUserAgainToMintTheTokens(t *testing.T) {
	w := newExchangeWorld(t, nil)
	w.saveUser(t, nil)
	faulty := &faultyStorage{Storage: w.exchange.storage, userErr: errStorageDown}
	w.exchange.storage = faulty

	tokens, err := w.do()

	require.NoError(t, err, "the minting reads nothing: a user read that fails would have failed it before")
	assert.NotEmpty(t, tokens.IDToken)
	assert.Zero(t, faulty.userReads)
}
