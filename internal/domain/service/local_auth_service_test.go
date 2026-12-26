package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestLocalAuthService_AuthenticateLocalCredentials_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	allowTenant(storage)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewLocalAuthService(storage, crypto, clock)

	tenantUUID := uuid.New()
	partitionID := int64(1)
	providerUUID := uuid.New()
	userID := uuid.New()
	identityID := uuid.New()

	storage.GetUserIdentityByIdentifierMock.Expect(minimock.AnyContext, tenantUUID, partitionID, providerUUID, "testuser").Return(&model.UserIdentity{
		ID:            identityID,
		UserProfileID: userID,
	}, nil)

	storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantUUID, providerUUID).Return(&model.IdentityProvider{
		ID:          providerUUID,
		PartitionID: partitionID,
		Enabled:     true,
	}, nil)

	storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantUUID, partitionID, userID, providerUUID).Return(&model.PasswordCredential{
		UserProfileID: userID,
		Argon2Hash:    "real-hash",
	}, nil)

	crypto.CompareCredentialMock.Expect("real-hash", "password123").Return(true, nil)

	storage.GetUserProfileByIDMock.Expect(minimock.AnyContext, tenantUUID, partitionID, userID).Return(&model.UserProfile{
		ID:             userID,
		LifecycleState: model.LifecycleActivated,
	}, nil)

	storage.TrackUserLoginMock.Set(func(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error {
		return nil
	})

	cmd := port.LocalLoginCommand{
		TenantID:          tenantUUID,
		PartitionID:       partitionID,
		ProviderID:        providerUUID,
		Identifier:        "testuser",
		PlaintextPassword: "password123",
	}

	resp, err := svc.AuthenticateLocalCredentials(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.UserProfileID != userID {
		t.Errorf("expected user profile ID %s, got %s", userID, resp.UserProfileID)
	}
}

func TestLocalAuthService_AuthenticateLocalCredentials_UserNotFound_TimingAttackMitigation(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	allowTenant(storage)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewLocalAuthService(storage, crypto, clock)

	tenantUUID := uuid.New()
	partitionID := int64(1)
	providerUUID := uuid.New()

	// Storage returns identity not found error
	storage.GetUserIdentityByIdentifierMock.Expect(minimock.AnyContext, tenantUUID, partitionID, providerUUID, "nonexistent").Return(nil, port.ErrIdentityNotFound)

	// Crypto MUST spend the time of a comparison on a dummy hash to prevent timing attacks
	crypto.CompareAgainstDummyMock.Expect("somepassword").Return()

	cmd := port.LocalLoginCommand{
		TenantID:          tenantUUID,
		PartitionID:       partitionID,
		ProviderID:        providerUUID,
		Identifier:        "nonexistent",
		PlaintextPassword: "somepassword",
	}

	_, err := svc.AuthenticateLocalCredentials(context.Background(), cmd)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestLocalAuthService_AuthenticateLocalCredentials_SelfResolve_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewLocalAuthService(storage, crypto, clock)

	tenantUUID := uuid.New()
	partitionID := int64(42)
	providerUUID := uuid.New()
	userID := uuid.New()
	identityID := uuid.New()

	// Mock ResolveTenantByUUID to resolve default partition
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(&model.Tenant{
		ID:               tenantUUID,
		DefaultPartition: &partitionID,
		IsActive:         true,
	}, nil)

	// Mock GetEnabledIdentityProviders to resolve the username-password provider
	storage.GetEnabledIdentityProvidersMock.Expect(minimock.AnyContext, tenantUUID).Return([]model.IdentityProvider{
		{
			ID:          providerUUID,
			TenantID:    tenantUUID,
			IDPType:     model.UsernamePasswordIDPType,
			PartitionID: partitionID,
			Enabled:     true,
		},
	}, nil)

	storage.GetUserIdentityByIdentifierMock.Expect(minimock.AnyContext, tenantUUID, partitionID, providerUUID, "testuser").Return(&model.UserIdentity{
		ID:            identityID,
		UserProfileID: userID,
	}, nil)

	storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantUUID, providerUUID).Return(&model.IdentityProvider{
		ID:          providerUUID,
		PartitionID: partitionID,
		Enabled:     true,
	}, nil)

	storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantUUID, partitionID, userID, providerUUID).Return(&model.PasswordCredential{
		UserProfileID: userID,
		Argon2Hash:    "real-hash",
	}, nil)

	crypto.CompareCredentialMock.Expect("real-hash", "password123").Return(true, nil)

	storage.GetUserProfileByIDMock.Expect(minimock.AnyContext, tenantUUID, partitionID, userID).Return(&model.UserProfile{
		ID:             userID,
		LifecycleState: model.LifecycleActivated,
	}, nil)

	storage.TrackUserLoginMock.Set(func(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error {
		return nil
	})

	cmd := port.LocalLoginCommand{
		TenantID:          tenantUUID,
		PartitionID:       0,        // Triggers partition self-resolution!
		ProviderID:        uuid.Nil, // Triggers provider self-resolution!
		Identifier:        "testuser",
		PlaintextPassword: "password123",
	}

	resp, err := svc.AuthenticateLocalCredentials(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.UserProfileID != userID {
		t.Errorf("expected user profile ID %s, got %s", userID, resp.UserProfileID)
	}
}

func TestLocalAuthService_GetLoginContext_InteractionSessionZeroPartition_Fallback(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewLocalAuthService(storage, crypto, clock)

	tenantUUID := uuid.New()
	defaultPartitionID := int64(42)
	interactionID := uuid.New()
	clientUUID := uuid.New()
	groupUUID := uuid.New()

	// 1. Resolve Tenant Context
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(&model.Tenant{
		ID:               tenantUUID,
		DefaultPartition: &defaultPartitionID,
		Config: model.TenantConfig{
			AllowSignup: false,
		},
		IsActive: true,
	}, nil)

	// 2. Fetch enabled providers
	storage.GetEnabledIdentityProvidersMock.Expect(minimock.AnyContext, tenantUUID).Return([]model.IdentityProvider{
		{
			ID:          uuid.New(),
			TenantID:    tenantUUID,
			IDPType:     model.UsernamePasswordIDPType,
			PartitionID: defaultPartitionID,
			Enabled:     true,
			Alias:       "username-password",
		},
	}, nil)

	// 3. Resolve Interaction Session (with PartitionID = 0)
	storage.GetInteractionSessionMock.Expect(minimock.AnyContext, tenantUUID, interactionID).Return(&model.InteractionSession{
		ID:          interactionID,
		TenantID:    tenantUUID,
		ClientID:    "test_client",
		PartitionID: 0, // This is 0, mimicking our database condition!
	}, nil)

	// 4. Resolve application and group
	storage.GetApplicationByClientIDMock.Expect(minimock.AnyContext, tenantUUID, "test_client").Return(&model.Application{
		ID: clientUUID,
	}, &model.ApplicationProfile{}, &model.ApplicationGroup{
		ID:            groupUUID,
		AllowedIDPIDs: []uuid.UUID{uuid.New()},
	}, nil)

	// 5. Get identity providers by UUIDs for the group
	storage.GetIdentityProvidersByUUIDsMock.Set(func(ctx context.Context, tenantID uuid.UUID, uuids []uuid.UUID) ([]model.IdentityProvider, error) {
		return []model.IdentityProvider{
			{
				ID:          uuids[0],
				TenantID:    tenantID,
				IDPType:     model.UsernamePasswordIDPType,
				PartitionID: defaultPartitionID,
				Enabled:     true,
				Alias:       "username-password",
			},
		}, nil
	})

	cmd := port.GetLoginContextCommand{
		TenantID:      tenantUUID,
		InteractionID: interactionID.String(),
	}

	resp, err := svc.GetLoginContext(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// ASSERTION: The partition ID must fallback to the tenant default partition ID (42) and NOT be overwritten by the session's 0!
	if resp.PartitionID != defaultPartitionID {
		t.Errorf("expected partition ID %d, got %d", defaultPartitionID, resp.PartitionID)
	}
}

// =============================================================================
// Timing: every refusal that did not reach a stored hash spends the time of one
// =============================================================================

// localAuthFixture is a service over strict mocks, with an identity of a user that exists.
type localAuthFixture struct {
	svc      *LocalAuthService
	storage  *portmock.StorageMock
	crypto   *portmock.CryptoMock
	clock    *portmock.MockClock
	tenant   uuid.UUID
	provider uuid.UUID
	userID   uuid.UUID
	cmd      port.LocalLoginCommand
}

func newLocalAuthFixture(t *testing.T) *localAuthFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	crypto := portmock.NewCryptoMock(ctrl)
	clock := portmock.NewMockClock(time.Now())
	f := &localAuthFixture{
		svc: NewLocalAuthService(storage, crypto, clock), storage: storage, crypto: crypto, clock: clock,
		tenant: uuid.New(), provider: uuid.New(), userID: uuid.New(),
	}
	f.cmd = port.LocalLoginCommand{TenantID: f.tenant, PartitionID: 1, ProviderID: f.provider, Identifier: "alice", PlaintextPassword: "pw"}
	storage.GetUserIdentityByIdentifierMock.Return(&model.UserIdentity{ID: uuid.New(), UserProfileID: f.userID}, nil)
	return f
}

func TestLocalAuth_AnUnknownProviderSpendsTheTimeOfAComparison(t *testing.T) {
	f := newLocalAuthFixture(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(nil, port.ErrIdentityProviderNotFound)
	f.crypto.CompareAgainstDummyMock.Expect("pw").Return()

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	assert.ErrorIs(t, err, port.ErrInvalidCredentials)
}

func TestLocalAuth_AMissingPasswordCredentialSpendsTheTimeOfAComparison(t *testing.T) {
	f := newLocalAuthFixture(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(nil, port.ErrPasswordCredentialNotFound)
	f.crypto.CompareAgainstDummyMock.Expect("pw").Return()

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	assert.ErrorIs(t, err, port.ErrInvalidCredentials)
}

// A locked account is refused without comparing the password, and still takes the time of a comparison. Inside the
// service the lockout keeps its own error: the login page shows every failure alike, the log tells them apart.
func TestLocalAuth_ALockedAccountIsToldApartInternallyAndSpendsTheTimeOfAComparison(t *testing.T) {
	f := newLocalAuthFixture(t)
	until := f.clock.Now().Add(10 * time.Minute)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash", BlockedUntil: &until}, nil)
	f.crypto.CompareAgainstDummyMock.Expect("pw").Return()

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	assert.ErrorIs(t, err, port.ErrAccountTemporarilyLocked)
	assert.NotErrorIs(t, err, port.ErrInvalidCredentials, "the distinction is kept for the audit trail")
}

// =============================================================================
// A busy node is not a wrong password: it must never count toward a lockout
// =============================================================================

func TestLocalAuth_ABusyNodeIsNotAFailedAttemptAndLocksNobodyOut(t *testing.T) {
	f := newLocalAuthFixture(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash"}, nil)
	f.crypto.CompareCredentialMock.Return(false, port.ErrBusy)
	// The strict storage mock fails the test on UpdatePasswordLockoutState: a flood of requests that the node had no
	// room to answer would otherwise lock every account it targets.

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	assert.ErrorIs(t, err, port.ErrBusy)
	assert.NotErrorIs(t, err, port.ErrInvalidCredentials, "it is not a wrong password")
}

func TestLocalAuth_AWrongPasswordStillCountsTowardTheLockout(t *testing.T) {
	f := newLocalAuthFixture(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true, Config: model.IdentityProviderConfig{MaxFailedVerificationCount: 5, PasswordBlockedTime: 60}}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash"}, nil)
	f.crypto.CompareCredentialMock.Return(false, nil)
	f.storage.UpdatePasswordLockoutStateMock.Return(nil)

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	assert.ErrorIs(t, err, port.ErrInvalidCredentials)
	assert.Equal(t, uint64(1), f.storage.UpdatePasswordLockoutStateAfterCounter(), "a wrong password is counted, as before")
}
