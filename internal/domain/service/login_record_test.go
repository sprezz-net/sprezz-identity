package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A login is counted, and the identity linked to the profile, when the session exists: that is the one moment a sign-in has
// happened. These tests run on the in-memory store, so the link and the count are read back and not just expected as calls.

// signedInUser is a profile of the partition of the flow fixture, with no identity yet at a provider.
func (f *flowFixture) signedInUser(t *testing.T) (uuid.UUID, uuid.UUID) {
	t.Helper()
	user, provider := uuid.New(), uuid.New()
	require.NoError(t, f.storage.SaveUserProfile(context.Background(), f.tenantID, f.partition.ID, model.UserProfile{
		ID: user, TenantID: f.tenantID, PartitionID: f.partition.ID, LifecycleState: model.LifecycleActivated, Email: "u@example.com", PreferredUsername: "u",
	}))
	return user, provider
}

func (f *flowFixture) promoteWith(t *testing.T, mutate func(*port.PromoteSessionCommand)) error {
	t.Helper()
	flow := f.start(t, f.partition, nil)
	cmd := port.PromoteSessionCommand{TenantID: f.tenantID, SessionID: flow.Session.ID, PartitionID: f.partition.ID}
	mutate(&cmd)
	_, err := f.svc.PromoteSession(context.Background(), cmd)
	return err
}

func (f *flowFixture) identityOf(user uuid.UUID) []model.UserIdentity {
	ids, err := f.storage.GetUserIdentities(context.Background(), user)
	if err != nil {
		return nil
	}
	return ids
}

func TestLoginRecord_ASignInIsCountedOnceWhenItsSessionExists(t *testing.T) {
	f := newFlowFixture(t)
	user, provider := f.signedInUser(t)

	require.NoError(t, f.promoteWith(t, func(c *port.PromoteSessionCommand) {
		c.UserProfileID, c.IdentityProviderID, c.ExternalSubject = user, provider, "upstream-subject-1"
	}))

	ids := f.identityOf(user)
	require.Len(t, ids, 1, "the identity is linked to the profile")
	assert.Equal(t, 1, ids[0].LoginCount)
	assert.Equal(t, "upstream-subject-1", ids[0].ExternalIdentityID)
	require.NotNil(t, ids[0].LastLoginAt)
	assert.Equal(t, f.clock.Now(), *ids[0].LastLoginAt)
}

func TestLoginRecord_EachFurtherSignInAddsOne(t *testing.T) {
	f := newFlowFixture(t)
	user, provider := f.signedInUser(t)
	signIn := func() error {
		return f.promoteWith(t, func(c *port.PromoteSessionCommand) {
			c.UserProfileID, c.IdentityProviderID, c.ExternalSubject = user, provider, "s"
		})
	}

	require.NoError(t, signIn())
	require.NoError(t, signIn())
	require.NoError(t, signIn())

	ids := f.identityOf(user)
	require.Len(t, ids, 1)
	assert.Equal(t, 3, ids[0].LoginCount)
}

// The partition of the identity is the partition of the user, which is not always the one of the cookie.
func TestLoginRecord_TheIdentityIsRecordedInThePartitionOfTheUserAndNotOfTheCookie(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{IsActive: true}, nil)
	storage.GetPartitionByIDMock.Return(&model.Partition{ID: 7, AliasName: "customers"}, nil)
	storage.PromoteSSOSessionMock.Return(nil)
	tenant, user, provider := uuid.New(), uuid.New(), uuid.New()
	var gotPartition int64
	storage.TrackUserLoginMock.Set(func(_ context.Context, _ uuid.UUID, partitionID int64, _ uuid.UUID, _ uuid.UUID, _ string, _ time.Time) error {
		gotPartition = partitionID
		return nil
	})
	svc := NewSSOSessionService(storage, sessionCrypto(t), portmock.NewMockClock(time.Now()), "production", SSOSessionPolicy{})

	_, err := svc.PromoteSession(context.Background(), port.PromoteSessionCommand{
		TenantID: tenant, SessionID: uuid.New(), PartitionID: 7, UserProfileID: user, IdentityProviderID: provider,
		ExternalSubject: "s", IdentityPartitionID: 99,
	})

	require.NoError(t, err)
	assert.Equal(t, int64(99), gotPartition)
}

// A sign-in that produces no session counts nothing and links nothing.
func TestLoginRecord_ASignInWithoutASessionCountsNothingAndLinksNothing(t *testing.T) {
	f := newFlowFixture(t)
	user, provider := f.signedInUser(t)

	_, err := f.svc.PromoteSession(context.Background(), port.PromoteSessionCommand{
		TenantID: f.tenantID, SessionID: uuid.New(), PartitionID: f.partition.ID, // no such pending session
		UserProfileID: user, IdentityProviderID: provider, ExternalSubject: "s",
	})

	require.ErrorIs(t, err, port.ErrSessionNotFound)
	assert.Empty(t, f.identityOf(user))
}

// Two submits of the same sign-in race for one pending session. One wins, so the login is counted once.
func TestLoginRecord_ADoubleSubmitCountsTheLoginOnce(t *testing.T) {
	f := newFlowFixture(t)
	user, provider := f.signedInUser(t)
	flow := f.start(t, f.partition, nil)
	cmd := port.PromoteSessionCommand{
		TenantID: f.tenantID, SessionID: flow.Session.ID, PartitionID: f.partition.ID,
		UserProfileID: user, IdentityProviderID: provider, ExternalSubject: "s",
	}

	const submits = 8
	var wg sync.WaitGroup
	for range submits {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = f.svc.PromoteSession(context.Background(), cmd)
		}()
	}
	wg.Wait()

	ids := f.identityOf(user)
	require.Len(t, ids, 1)
	assert.Equal(t, 1, ids[0].LoginCount)
}

// Nothing to count it under: a session for a user who did not come through an identity provider records nothing.
func TestLoginRecord_ASessionWithoutAnIdentityRecordsNothing(t *testing.T) {
	f := newFlowFixture(t)
	user, _ := f.signedInUser(t)

	require.NoError(t, f.promoteWith(t, func(c *port.PromoteSessionCommand) { c.UserProfileID = user }))

	assert.Empty(t, f.identityOf(user))
}

// The counter is not worth locking anyone out for.
func TestLoginRecord_AFailureToCountDoesNotFailTheSignIn(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{IsActive: true}, nil)
	storage.GetPartitionByIDMock.Return(&model.Partition{ID: 7, AliasName: "customers"}, nil)
	storage.PromoteSSOSessionMock.Return(nil)
	storage.TrackUserLoginMock.Return(errors.New("connection reset"))
	sink := &recordingEvent{}
	svc := NewSSOSessionService(storage, sessionCrypto(t), portmock.NewMockClock(time.Now()), "production", SSOSessionPolicy{}).WithEvent(sink)

	_, err := svc.PromoteSession(context.Background(), port.PromoteSessionCommand{
		TenantID: uuid.New(), SessionID: uuid.New(), PartitionID: 7, UserProfileID: uuid.New(), IdentityProviderID: uuid.New(), ExternalSubject: "s",
	})

	require.NoError(t, err)
	assert.Equal(t, []model.AuditEventType{model.SignOnEvent}, sink.types(), "the sign-in stands, and is published")
}

// ---- the services decide and no longer count ----

// The federated callback used to link the provider's subject to the account before it asked whether the account may sign in.
// A refused sign-in now touches no storage that links: the strict mock would fail on a call to TrackUserLogin.
func TestLoginRecord_ARefusedFederatedSignInLinksNothing(t *testing.T) {
	w := newCallbackWorld(t)
	w.handshake(time.Minute)
	w.providerFound()
	w.tokensTraded()
	w.claims(map[string]any{"sub": "first-time-subject", "email": upstreamSecretEmail, "email_verified": true})
	w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(nil, port.ErrSessionNotFound)
	w.storage.FindProfileByEmailMock.Return(&model.UserProfile{ID: w.userID, Blocked: true, LifecycleState: model.LifecycleActivated}, nil)

	err := w.callback()

	require.ErrorIs(t, err, model.ErrAccountBlocked)
	assert.Equal(t, uint64(0), w.storage.TrackUserLoginAfterCounter(), "a blocked account is not linked to the subject of a first-time sign-in")
}

// A successful callback names the subject, so that the session can count the login under it.
func TestLoginRecord_ASuccessfulFederatedCallbackHandsTheSubjectToTheSession(t *testing.T) {
	w := newCallbackWorld(t)
	w.handshake(time.Minute)
	w.providerFound()
	w.tokensTraded()
	w.claims(map[string]any{"sub": "upstream-subject-1", "email": upstreamSecretEmail, "email_verified": true})
	w.storage.GetUserIdentityByProviderAndExternalIDMock.Return(&model.UserIdentity{UserProfileID: w.userID}, nil)
	w.storage.GetUserProfileByIDMock.Return(&model.UserProfile{ID: w.userID, LifecycleState: model.LifecycleActivated}, nil)
	w.storage.SaveFederatedSessionMock.Return(nil)

	resp, err := w.svc.ExecuteFederatedCallback(context.Background(), port.FederatedCallbackCommand{
		TenantID: w.tenant, IncomingState: "the-state", IncomingCode: "the-code", FlowSessionIDs: []uuid.UUID{w.flow},
	})

	require.NoError(t, err)
	assert.Equal(t, "upstream-subject-1", resp.ExternalSubject)
	assert.Equal(t, uint64(0), w.storage.TrackUserLoginAfterCounter(), "the callback does not count: the session does")
}

func TestLoginRecord_ASuccessfulPasswordSignInHandsTheTypedIdentifierToTheSession(t *testing.T) {
	f := newLocalAuthFixture(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash"}, nil)
	f.crypto.CompareCredentialMock.Return(true, nil)
	f.storage.GetUserProfileByIDMock.Return(&model.UserProfile{ID: f.userID, PartitionID: 1, LifecycleState: model.LifecycleActivated}, nil)

	resp, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	require.NoError(t, err)
	assert.Equal(t, f.cmd.Identifier, resp.ExternalSubject)
	assert.Equal(t, uint64(0), f.storage.TrackUserLoginAfterCounter())
}

// ---- a code exchange is not a sign-in ----

// A federated sign-in is counted once, with its session. A client that redeems the code of that sign-in is not a second sign-in,
// and a session with several clients has several exchanges: none of them counts, and none of them links.
func TestLoginRecord_ExchangingAnAuthorizationCodeCountsNothing(t *testing.T) {
	w := newRefreshWorld(t)
	user := model.UserProfile{ID: w.userID}
	upstream := uuid.New()
	code := func() string {
		c := uuid.NewString()
		require.NoError(t, w.storage.SaveAuthSession(context.Background(), model.AuthorizationCodeSession{
			Code: c, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: user.ID.String(),
			RedirectURI: "https://app.example.com/cb", Scopes: []string{"openid"}, ExpiresAt: w.clock.Now().Add(time.Minute),
			SessionID: uuid.NewString(), IdentityProviderID: upstream, IdentityProviderType: model.OpenIDConnectIDPType,
		}))
		return c
	}

	for range 3 {
		_, err := w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
			TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: code(), Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
		})
		require.NoError(t, err)
	}

	ids, err := w.storage.GetUserIdentitiesByProfileID(context.Background(), w.tenant.ID, w.partition.ID, user.ID)
	require.NoError(t, err)
	for _, id := range ids {
		assert.NotEqual(t, upstream, id.IdentityProviderID, "the exchange linked nothing")
	}
}
