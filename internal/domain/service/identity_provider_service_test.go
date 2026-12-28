package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyPassword_Success(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now().Truncate(time.Second)
	clock := portmock.NewMockClock(now)
	service := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	tenantID := uuid.New()
	userID := uuid.New()
	providerID := uuid.New()

	password := "MySecretPassword1"
	hash := "$argon2id$v=19$m=65536,t=1,p=4$fakehashsalt$dummy"

	cred := &model.PasswordCredential{
		UserProfileID:           userID,
		IdentityProviderID:      providerID,
		Argon2Hash:              hash,
		FailedVerificationCount: 2,
	}

	crypto.CompareCredentialMock.Expect(hash, password).Return(true, nil)

	storage.GetUserProfileByIDMock.Expect(context.Background(), tenantID, 0, userID).Return(&model.UserProfile{ID: userID, PartitionID: 1, LifecycleState: model.LifecycleActivated}, nil)
	storage.GetIdentityProvidersMock.Expect(context.Background(), tenantID).Return([]model.IdentityProvider{
		{
			ID:          providerID,
			TenantID:    tenantID,
			IDPType:     model.UsernamePasswordIDPType,
			Enabled:     true,
			PartitionID: 1,
			Config: model.IdentityProviderConfig{
				MaxFailedVerificationCount: 3,
				PasswordBlockedTime:        60,
			},
		},
	}, nil)
	storage.GetPasswordCredentialByProfileIDMock.Expect(context.Background(), tenantID, 1, userID, providerID).Return(cred, nil)
	storage.ResetPasswordCountersMock.Expect(context.Background(), tenantID, 1, userID, providerID).Return(nil)

	valid, err := service.VerifyPassword(context.Background(), tenantID, userID, password)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !valid {
		t.Error("expected true, got false")
	}
}

func TestVerifyPassword_FailureAndBlocking(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now().Truncate(time.Second)
	clock := portmock.NewMockClock(now)
	service := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	tenantID := uuid.New()
	userID := uuid.New()
	providerID := uuid.New()

	hash := "$argon2id$v=19$m=65536,t=1,p=4$fakehashsalt$dummy"

	cred := &model.PasswordCredential{
		UserProfileID:           userID,
		IdentityProviderID:      providerID,
		Argon2Hash:              hash,
		FailedVerificationCount: 2, // Next failure should block
	}

	crypto.CompareCredentialMock.Expect(hash, "WrongPassword").Return(false, nil)

	storage.GetUserProfileByIDMock.Expect(context.Background(), tenantID, 0, userID).Return(&model.UserProfile{ID: userID, PartitionID: 1, LifecycleState: model.LifecycleActivated}, nil)
	storage.GetIdentityProvidersMock.Expect(context.Background(), tenantID).Return([]model.IdentityProvider{
		{
			ID:          providerID,
			TenantID:    tenantID,
			IDPType:     model.UsernamePasswordIDPType,
			Enabled:     true,
			PartitionID: 1,
			Config: model.IdentityProviderConfig{
				MaxFailedVerificationCount: 3,
				PasswordBlockedTime:        60,
			},
		},
	}, nil)
	storage.GetPasswordCredentialByProfileIDMock.Expect(context.Background(), tenantID, 1, userID, providerID).Return(cred, nil)

	blockedTime := now.Add(60 * time.Second)
	storage.UpdatePasswordLockoutStateMock.Expect(context.Background(), tenantID, 1, userID, providerID, 3, &now, &blockedTime).Return(nil)

	valid, err := service.VerifyPassword(context.Background(), tenantID, userID, "WrongPassword")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid {
		t.Error("expected false, got true")
	}
}

func TestVerifyPassword_Blocked_RejectsWithinBlockedTime(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now().Truncate(time.Second)
	clock := portmock.NewMockClock(now)
	service := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	tenantID := uuid.New()
	userID := uuid.New()
	providerID := uuid.New()

	blockedUntil := now.Add(30 * time.Second)
	cred := &model.PasswordCredential{
		UserProfileID:           userID,
		IdentityProviderID:      providerID,
		BlockedUntil:            &blockedUntil,
		FailedVerificationCount: 3,
	}

	storage.GetUserProfileByIDMock.Expect(context.Background(), tenantID, 0, userID).Return(&model.UserProfile{ID: userID, PartitionID: 1, LifecycleState: model.LifecycleActivated}, nil)
	storage.GetIdentityProvidersMock.Expect(context.Background(), tenantID).Return([]model.IdentityProvider{
		{
			ID:          providerID,
			TenantID:    tenantID,
			IDPType:     model.UsernamePasswordIDPType,
			Enabled:     true,
			PartitionID: 1,
			Config: model.IdentityProviderConfig{
				MaxFailedVerificationCount: 3,
				PasswordBlockedTime:        60,
			},
		},
	}, nil)
	storage.GetPasswordCredentialByProfileIDMock.Expect(context.Background(), tenantID, 1, userID, providerID).Return(cred, nil)

	valid, err := service.VerifyPassword(context.Background(), tenantID, userID, "MySecretPassword1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid {
		t.Error("expected false (blocked), got true")
	}
}

func TestVerifyPassword_Blocked_Expires_UnblocksWithCorrectPassword(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now().Truncate(time.Second)
	clock := portmock.NewMockClock(now)
	service := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	tenantID := uuid.New()
	userID := uuid.New()
	providerID := uuid.New()

	password := "MySecretPassword1"
	hash := "$argon2id$v=19$m=65536,t=1,p=4$fakehashsalt$dummy"

	blockedUntil := now.Add(-30 * time.Second) // expired 30s ago
	cred := &model.PasswordCredential{
		UserProfileID:           userID,
		IdentityProviderID:      providerID,
		BlockedUntil:            &blockedUntil,
		FailedVerificationCount: 3,
		Argon2Hash:              hash,
	}

	crypto.CompareCredentialMock.Expect(hash, password).Return(true, nil)

	storage.GetUserProfileByIDMock.Expect(context.Background(), tenantID, 0, userID).Return(&model.UserProfile{ID: userID, PartitionID: 1, LifecycleState: model.LifecycleActivated}, nil)
	storage.GetIdentityProvidersMock.Expect(context.Background(), tenantID).Return([]model.IdentityProvider{
		{
			ID:          providerID,
			TenantID:    tenantID,
			IDPType:     model.UsernamePasswordIDPType,
			Enabled:     true,
			PartitionID: 1,
			Config: model.IdentityProviderConfig{
				MaxFailedVerificationCount: 3,
				PasswordBlockedTime:        60,
			},
		},
	}, nil)
	storage.GetPasswordCredentialByProfileIDMock.Expect(context.Background(), tenantID, 1, userID, providerID).Return(cred, nil)
	storage.ResetPasswordCountersMock.Expect(context.Background(), tenantID, 1, userID, providerID).Return(nil)

	valid, err := service.VerifyPassword(context.Background(), tenantID, userID, password)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !valid {
		t.Error("expected true, got false")
	}
}

func newDiscoveryFixture(t *testing.T) (*IdentityProviderService, *portmock.FederationClientMock) {
	t.Helper()
	ctrl := minimock.NewController(t)
	fc := portmock.NewFederationClientMock(ctrl)
	svc := NewIdentityProviderService(
		portmock.NewStorageMock(ctrl),
		portmock.NewAdminStorageMock(ctrl),
		portmock.NewCryptoMock(ctrl),
		portmock.NewMockClock(time.Now()),
		fc,
	)
	return svc, fc
}

func TestIdentityProviderService_DiscoverOIDC_DelegatesToFederationClient(t *testing.T) {
	svc, fc := newDiscoveryFixture(t)
	endpoint := "https://idp.example.com/.well-known/openid-configuration"
	want := &model.OIDCDiscoveryMetadata{
		Issuer:             "https://idp.example.com",
		ScopesSupported:    []string{"openid", "email"},
		ACRValuesSupported: []string{"mfa"},
	}

	fc.FetchOIDCDiscoveryMetadataMock.Expect(minimock.AnyContext, endpoint).Return(want, nil)

	got, err := svc.DiscoverOIDC(context.Background(), endpoint)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestIdentityProviderService_DiscoverOIDC_RequiresEndpoint(t *testing.T) {
	svc, _ := newDiscoveryFixture(t)

	got, err := svc.DiscoverOIDC(context.Background(), "")
	assert.Error(t, err)
	assert.Nil(t, got)
}

func TestIdentityProviderService_DiscoverOIDC_PropagatesClientErrors(t *testing.T) {
	svc, fc := newDiscoveryFixture(t)
	boom := errors.New("secure boundary restriction rejected target scheme")

	fc.FetchOIDCDiscoveryMetadataMock.Return(nil, boom)

	_, err := svc.DiscoverOIDC(context.Background(), "http://idp.example.com/.well-known/openid-configuration")
	assert.ErrorIs(t, err, boom)
}
