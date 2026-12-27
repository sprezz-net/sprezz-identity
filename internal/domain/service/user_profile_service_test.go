package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserProfileService_CreateUserProfile(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	svc := NewUserProfileService(storage, adminStorage, crypto, clock)

	tenantID := uuid.New()
	partitionID := int64(1)
	idpID := uuid.New()

	storage.SaveUserProfileMock.Set(func(ctx context.Context, tID uuid.UUID, pID int64, profile model.UserProfile) error {
		if tID != tenantID {
			t.Errorf("expected tenant ID %s, got %s", tenantID, tID)
		}
		if profile.Name != "Alice Smith" {
			t.Errorf("expected name 'Alice Smith', got %q", profile.Name)
		}
		return nil
	})

	crypto.HashCredentialMock.Expect("MySecretPassword").Return("hashed_pw", nil)

	storage.SavePasswordCredentialMock.Set(func(ctx context.Context, cred model.PasswordCredential) error {
		if cred.Argon2Hash != "hashed_pw" {
			t.Errorf("expected hashed password, got %q", cred.Argon2Hash)
		}
		return nil
	})

	storage.UpsertUserIdentityMock.Set(func(ctx context.Context, tID uuid.UUID, pID int64, identity model.UserIdentity) error {
		return nil
	})

	cmd := port.CreateUserProfileCommand{
		TenantID:           tenantID,
		PartitionID:        partitionID,
		IdentityProviderID: idpID,
		Username:           "alice",
		Email:              "alice@example.com",
		EmailVerified:      true,
		FirstName:          "Alice",
		LastName:           "Smith",
		Password:           "MySecretPassword",
		LifecycleState:     model.LifecycleActivated,
		CreatedAt:          time.Now(),
	}

	profile, err := svc.CreateUserProfile(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Name != "Alice Smith" {
		t.Errorf("expected profile name 'Alice Smith', got %q", profile.Name)
	}
}

func TestUserProfileService_ChangeUserPassword(t *testing.T) {
	t.Run("ValidationFailure", func(t *testing.T) {
		svc := NewUserProfileService(nil, nil, nil, nil)
		err := svc.ChangeUserPassword(context.Background(), port.ChangePasswordCommand{
			TenantID:        uuid.New(),
			PartitionID:     1,
			UserProfileID:   uuid.New(),
			CurrentPassword: "",
			NewPassword:     "NewValidPass123",
		})
		if err == nil {
			t.Fatal("expected error for empty current password")
		}

		err = svc.ChangeUserPassword(context.Background(), port.ChangePasswordCommand{
			TenantID:        uuid.New(),
			PartitionID:     1,
			UserProfileID:   uuid.New(),
			CurrentPassword: "pass",
			NewPassword:     string(make([]byte, 65)),
		})
		if err == nil {
			t.Fatal("expected error for new password exceeding 64 chars")
		}
	})

	t.Run("InvalidCurrentPassword", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		clock := portmock.NewMockClock(time.Now())
		svc := NewUserProfileService(storage, nil, crypto, clock)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idpID := uuid.New()

		storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, partitionID, model.UsernamePasswordIDPType).Return([]model.IdentityProvider{
			{ID: idpID, IDPType: model.UsernamePasswordIDPType},
		}, nil)

		storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID, idpID).Return(&model.PasswordCredential{
			UserProfileID:      userProfileID,
			IdentityProviderID: idpID,
			Argon2Hash:         "existing_hash",
		}, nil)

		crypto.CompareCredentialMock.Expect("existing_hash", "WrongPass").Return(false, nil)

		err := svc.ChangeUserPassword(context.Background(), port.ChangePasswordCommand{
			TenantID:        tenantID,
			PartitionID:     partitionID,
			UserProfileID:   userProfileID,
			CurrentPassword: "WrongPass",
			NewPassword:     "NewPass1234",
		})
		if err == nil {
			t.Fatal("expected error on invalid password")
		}
	})

	t.Run("Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		clock := portmock.NewMockClock(time.Now())
		svc := NewUserProfileService(storage, nil, crypto, clock)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idpID := uuid.New()

		storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, partitionID, model.UsernamePasswordIDPType).Return([]model.IdentityProvider{
			{ID: idpID, IDPType: model.UsernamePasswordIDPType},
		}, nil)

		storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID, idpID).Return(&model.PasswordCredential{
			UserProfileID:      userProfileID,
			IdentityProviderID: idpID,
			Argon2Hash:         "existing_hash",
		}, nil)

		crypto.CompareCredentialMock.Expect("existing_hash", "CorrectPass").Return(true, nil)
		crypto.HashCredentialMock.Expect("NewPass1234").Return("new_argon2_hash", nil)

		storage.SavePasswordCredentialMock.Set(func(ctx context.Context, cred model.PasswordCredential) error {
			if cred.Argon2Hash != "new_argon2_hash" {
				t.Errorf("expected hash 'new_argon2_hash', got %q", cred.Argon2Hash)
			}
			return nil
		})

		err := svc.ChangeUserPassword(context.Background(), port.ChangePasswordCommand{
			TenantID:        tenantID,
			PartitionID:     partitionID,
			UserProfileID:   userProfileID,
			CurrentPassword: "CorrectPass",
			NewPassword:     "NewPass1234",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestUserProfileService_ChangeUserEmail(t *testing.T) {
	t.Run("ValidationFailure", func(t *testing.T) {
		svc := NewUserProfileService(nil, nil, nil, nil)
		err := svc.ChangeUserEmail(context.Background(), port.ChangeEmailCommand{
			TenantID:        uuid.New(),
			PartitionID:     1,
			UserProfileID:   uuid.New(),
			CurrentPassword: "",
			NewEmail:        "",
		})
		if err == nil {
			t.Fatal("expected validation error")
		}
	})

	t.Run("InvalidPassword", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		clock := portmock.NewMockClock(time.Now())
		svc := NewUserProfileService(storage, nil, crypto, clock)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idpID := uuid.New()

		storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, partitionID, model.UsernamePasswordIDPType).Return([]model.IdentityProvider{
			{ID: idpID, IDPType: model.UsernamePasswordIDPType},
		}, nil)
		storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID, idpID).Return(&model.PasswordCredential{
			UserProfileID:      userProfileID,
			IdentityProviderID: idpID,
			Argon2Hash:         "pass_hash",
		}, nil)
		crypto.CompareCredentialMock.Expect("pass_hash", "bad_pass").Return(false, nil)

		err := svc.ChangeUserEmail(context.Background(), port.ChangeEmailCommand{
			TenantID:        tenantID,
			PartitionID:     partitionID,
			UserProfileID:   userProfileID,
			CurrentPassword: "bad_pass",
			NewEmail:        "new@example.com",
		})
		if err == nil {
			t.Fatal("expected error with bad password")
		}
	})

	t.Run("EmailCollision", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		clock := portmock.NewMockClock(time.Now())
		svc := NewUserProfileService(storage, nil, crypto, clock)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idpID := uuid.New()

		storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, partitionID, model.UsernamePasswordIDPType).Return([]model.IdentityProvider{
			{ID: idpID, IDPType: model.UsernamePasswordIDPType},
		}, nil)
		storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID, idpID).Return(&model.PasswordCredential{
			UserProfileID:      userProfileID,
			IdentityProviderID: idpID,
			Argon2Hash:         "pass_hash",
		}, nil)
		crypto.CompareCredentialMock.Expect("pass_hash", "good_pass").Return(true, nil)
		storage.FindProfileByEmailMock.Expect(minimock.AnyContext, tenantID, partitionID, "taken@example.com").Return(&model.UserProfile{
			ID:    uuid.New(), // Different profile ID
			Email: "taken@example.com",
		}, nil)

		err := svc.ChangeUserEmail(context.Background(), port.ChangeEmailCommand{
			TenantID:        tenantID,
			PartitionID:     partitionID,
			UserProfileID:   userProfileID,
			CurrentPassword: "good_pass",
			NewEmail:        "taken@example.com",
		})
		if err == nil {
			t.Fatal("expected error for collision email")
		}
	})

	t.Run("Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		adminStorage := portmock.NewAdminStorageMock(ctrl)
		crypto := portmock.NewCryptoMock(ctrl)
		clock := portmock.NewMockClock(time.Now())
		svc := NewUserProfileService(storage, adminStorage, crypto, clock)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idpID := uuid.New()

		storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, partitionID, model.UsernamePasswordIDPType).Return([]model.IdentityProvider{
			{ID: idpID, IDPType: model.UsernamePasswordIDPType},
		}, nil)
		storage.GetPasswordCredentialByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID, idpID).Return(&model.PasswordCredential{
			UserProfileID:      userProfileID,
			IdentityProviderID: idpID,
			Argon2Hash:         "pass_hash",
		}, nil)
		crypto.CompareCredentialMock.Expect("pass_hash", "good_pass").Return(true, nil)
		storage.FindProfileByEmailMock.Expect(minimock.AnyContext, tenantID, partitionID, "unique@example.com").Return(nil, nil)
		storage.GetPartitionByIDMock.Expect(minimock.AnyContext, tenantID, partitionID).Return(&model.Partition{
			ID:        partitionID,
			TenantID:  tenantID,
			AliasName: "test-partition",
		}, nil)
		existingProfile := &model.UserProfile{
			ID:            userProfileID,
			Email:         "old@example.com",
			EmailVerified: true,
		}
		storage.GetUserProfileByIDAndPartitionAliasMock.Expect(minimock.AnyContext, tenantID, "test-partition", userProfileID).Return(existingProfile, nil)
		adminStorage.UpdateUserProfileMock.Set(func(ctx context.Context, tID uuid.UUID, pID int64, profile model.UserProfile) error {
			if profile.Email != "unique@example.com" {
				t.Errorf("expected email 'unique@example.com', got %q", profile.Email)
			}
			if profile.EmailVerified {
				t.Error("expected EmailVerified to be reset to false")
			}
			return nil
		})

		err := svc.ChangeUserEmail(context.Background(), port.ChangeEmailCommand{
			TenantID:        tenantID,
			PartitionID:     partitionID,
			UserProfileID:   userProfileID,
			CurrentPassword: "good_pass",
			NewEmail:        "unique@example.com",
		})
		if err != nil {
			t.Fatalf("unexpected error during valid email change: %v", err)
		}
	})
}

func TestUserProfileService_ChangeUserName(t *testing.T) {
	t.Run("ValidationFailure", func(t *testing.T) {
		svc := NewUserProfileService(nil, nil, nil, nil)
		err := svc.ChangeUserName(context.Background(), port.ChangeNameCommand{
			TenantID:      uuid.New(),
			PartitionID:   1,
			UserProfileID: uuid.New(),
			NewName:       "   ",
		})
		if err == nil {
			t.Fatal("expected validation error for empty name")
		}
	})

	t.Run("Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		adminStorage := portmock.NewAdminStorageMock(ctrl)
		clock := portmock.NewMockClock(time.Now())
		svc := NewUserProfileService(storage, adminStorage, nil, clock)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()

		storage.GetPartitionByIDMock.Expect(minimock.AnyContext, tenantID, partitionID).Return(&model.Partition{
			ID:        partitionID,
			TenantID:  tenantID,
			AliasName: "part-alias",
		}, nil)
		storage.GetUserProfileByIDAndPartitionAliasMock.Expect(minimock.AnyContext, tenantID, "part-alias", userProfileID).Return(&model.UserProfile{
			ID:   userProfileID,
			Name: "Old Name",
		}, nil)
		adminStorage.UpdateUserProfileMock.Set(func(ctx context.Context, tID uuid.UUID, pID int64, profile model.UserProfile) error {
			if profile.Name != "Brand New Name" {
				t.Errorf("expected updated name 'Brand New Name', got %q", profile.Name)
			}
			return nil
		})

		err := svc.ChangeUserName(context.Background(), port.ChangeNameCommand{
			TenantID:      tenantID,
			PartitionID:   partitionID,
			UserProfileID: userProfileID,
			NewName:       "Brand New Name",
		})
		if err != nil {
			t.Fatalf("unexpected error changing name: %v", err)
		}
	})
}

func TestUserProfileService_DecoupleUserIdentity(t *testing.T) {
	t.Run("SingleIdentityCannotDecouple", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		svc := NewUserProfileService(storage, nil, nil, nil)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idp1 := uuid.New()

		storage.GetUserIdentitiesByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID).Return([]model.UserIdentity{
			{IdentityProviderID: idp1},
		}, nil)

		err := svc.DecoupleUserIdentity(context.Background(), port.DecoupleIdentityCommand{
			TenantID:           tenantID,
			PartitionID:        partitionID,
			UserProfileID:      userProfileID,
			IdentityProviderID: idp1,
		})
		if err == nil {
			t.Fatal("expected error when decoupling only identity")
		}
	})

	t.Run("IdentityNotCoupled", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		svc := NewUserProfileService(storage, nil, nil, nil)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idp1 := uuid.New()
		idp2 := uuid.New()
		unlinkedIDP := uuid.New()

		storage.GetUserIdentitiesByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID).Return([]model.UserIdentity{
			{IdentityProviderID: idp1},
			{IdentityProviderID: idp2},
		}, nil)

		err := svc.DecoupleUserIdentity(context.Background(), port.DecoupleIdentityCommand{
			TenantID:           tenantID,
			PartitionID:        partitionID,
			UserProfileID:      userProfileID,
			IdentityProviderID: unlinkedIDP,
		})
		if err == nil {
			t.Fatal("expected error when decoupling unlinked IDP")
		}
	})

	t.Run("DisallowedDecoupling", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		svc := NewUserProfileService(storage, nil, nil, nil)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idp1 := uuid.New()
		idp2 := uuid.New()

		storage.GetUserIdentitiesByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID).Return([]model.UserIdentity{
			{IdentityProviderID: idp1},
			{IdentityProviderID: idp2},
		}, nil)
		storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantID, idp1).Return(&model.IdentityProvider{
			ID:      idp1,
			IDPType: model.UsernamePasswordIDPType,
			Config:  model.IdentityProviderConfig{AllowDecoupling: false},
		}, nil)

		err := svc.DecoupleUserIdentity(context.Background(), port.DecoupleIdentityCommand{
			TenantID:           tenantID,
			PartitionID:        partitionID,
			UserProfileID:      userProfileID,
			IdentityProviderID: idp1,
		})
		if err == nil {
			t.Fatal("expected error when IDP disallows decoupling")
		}
	})

	t.Run("Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		adminStorage := portmock.NewAdminStorageMock(ctrl)
		svc := NewUserProfileService(storage, adminStorage, nil, nil)

		tenantID := uuid.New()
		partitionID := int64(1)
		userProfileID := uuid.New()
		idp1 := uuid.New()
		idp2 := uuid.New()

		storage.GetUserIdentitiesByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID).Return([]model.UserIdentity{
			{IdentityProviderID: idp1},
			{IdentityProviderID: idp2},
		}, nil)
		storage.GetIdentityProviderByUUIDMock.Expect(minimock.AnyContext, tenantID, idp2).Return(&model.IdentityProvider{
			ID:      idp2,
			IDPType: model.OpenIDConnectIDPType,
		}, nil)
		storage.InTransactionMock.Set(func(ctx context.Context, fn func(txRepo port.Storage) error) error {
			return fn(struct {
				port.Storage
				port.AdminStorage
			}{Storage: storage, AdminStorage: adminStorage})
		})
		adminStorage.DecoupleIdentityMock.Expect(minimock.AnyContext, userProfileID, idp2).Return(nil)
		storage.RevokeProviderGrantsMock.Expect(minimock.AnyContext, tenantID, userProfileID.String(), idp2).Return(nil)

		err := svc.DecoupleUserIdentity(context.Background(), port.DecoupleIdentityCommand{
			TenantID:           tenantID,
			PartitionID:        partitionID,
			UserProfileID:      userProfileID,
			IdentityProviderID: idp2,
		})
		if err != nil {
			t.Fatalf("unexpected error during decoupling: %v", err)
		}
	})
}

// What the user asked for when they remove a sign-in method: the link is gone, so is whatever they were granted through it,
// and nothing else of theirs changes. Over the real memory adapter, so that the answer is what the storage holds.
func TestUserProfileService_DecoupleUserIdentity_RemovesTheLinkAndTheGrantsOfThatProviderOnly(t *testing.T) {
	ctx := context.Background()
	storage := memory.NewStorage("production")
	tenantID, partitionID := uuid.New(), int64(1)
	require.NoError(t, storage.CreateTenant(ctx, model.Tenant{ID: tenantID, Domain: "decouple.example.com", IsActive: true}))
	local := model.IdentityProvider{ID: uuid.New(), TenantID: tenantID, IDPType: model.UsernamePasswordIDPType, Alias: "local", Enabled: true, PartitionID: partitionID}
	corp := model.IdentityProvider{ID: uuid.New(), TenantID: tenantID, IDPType: model.OpenIDConnectIDPType, Alias: "corp", Enabled: true, PartitionID: partitionID}
	require.NoError(t, storage.CreateIdentityProvider(ctx, tenantID, local))
	require.NoError(t, storage.CreateIdentityProvider(ctx, tenantID, corp))

	user, bystander := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{user, bystander} {
		require.NoError(t, storage.SaveUserProfile(ctx, tenantID, partitionID, model.UserProfile{ID: id, TenantID: tenantID, PartitionID: partitionID, PreferredUsername: id.String(), Email: id.String() + "@example.com"}))
		for _, p := range []uuid.UUID{local.ID, corp.ID} {
			require.NoError(t, storage.UpsertUserIdentity(ctx, tenantID, partitionID, model.UserIdentity{ID: uuid.New(), UserProfileID: id, IdentityProviderID: p, ExternalIdentityID: id.String() + p.String()}))
		}
	}
	grant := func(id string, subject uuid.UUID, provider uuid.UUID) {
		require.NoError(t, storage.SaveRefreshToken(ctx, model.RefreshToken{TokenID: id, TenantID: tenantID, Subject: subject.String(), IdentityProviderID: provider}))
	}
	grant("user-corp", user, corp.ID)
	grant("user-local", user, local.ID)
	grant("bystander-corp", bystander, corp.ID)
	svc := NewUserProfileService(storage, storage, nil, nil)

	err := svc.DecoupleUserIdentity(ctx, port.DecoupleIdentityCommand{TenantID: tenantID, PartitionID: partitionID, UserProfileID: user, IdentityProviderID: corp.ID})

	require.NoError(t, err)
	links, err := storage.GetUserIdentities(ctx, user)
	require.NoError(t, err)
	require.Len(t, links, 1, "the link of that provider is gone")
	assert.Equal(t, local.ID, links[0].IdentityProviderID, "and the other sign-in method stays")
	_, err = storage.GetRefreshToken(ctx, "user-corp")
	assert.Error(t, err, "what the user was granted through that provider is revoked")
	_, err = storage.GetRefreshToken(ctx, "user-local")
	assert.NoError(t, err, "not what they were granted through the other")
	_, err = storage.GetRefreshToken(ctx, "bystander-corp")
	assert.NoError(t, err, "and not what anyone else was")
	bystanderLinks, err := storage.GetUserIdentities(ctx, bystander)
	require.NoError(t, err)
	assert.Len(t, bystanderLinks, 2)

	err = svc.DecoupleUserIdentity(ctx, port.DecoupleIdentityCommand{TenantID: tenantID, PartitionID: partitionID, UserProfileID: user, IdentityProviderID: local.ID})
	assert.Error(t, err, "the last sign-in method cannot be removed")
	still, err := storage.GetUserIdentities(ctx, user)
	require.NoError(t, err)
	assert.Len(t, still, 1)
}

func TestUserProfileService_GetUserProfile(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	svc := NewUserProfileService(storage, nil, nil, nil)

	tenantID := uuid.New()
	partitionID := int64(1)
	userProfileID := uuid.New()

	storage.GetPartitionByIDMock.Expect(minimock.AnyContext, tenantID, partitionID).Return(&model.Partition{
		ID:        partitionID,
		TenantID:  tenantID,
		AliasName: "test-partition",
	}, nil)
	expectedProfile := &model.UserProfile{
		ID:   userProfileID,
		Name: "Alice Bob",
	}
	storage.GetUserProfileByIDAndPartitionAliasMock.Expect(minimock.AnyContext, tenantID, "test-partition", userProfileID).Return(expectedProfile, nil)

	profile, err := svc.GetUserProfile(context.Background(), port.GetUserProfileCommand{
		TenantID:      tenantID,
		PartitionID:   partitionID,
		UserProfileID: userProfileID,
	})
	if err != nil {
		t.Fatalf("unexpected error in GetUserProfile: %v", err)
	}
	if profile.ID != userProfileID {
		t.Errorf("expected profile ID %s, got %s", userProfileID, profile.ID)
	}
}

func TestUserProfileService_GetUserProfileDashboard(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	allowTenant(storage)
	svc := NewUserProfileService(storage, nil, nil, nil)

	tenantID := uuid.New()
	partitionID := int64(1)
	userProfileID := uuid.New()

	storage.GetPartitionByIDMock.Expect(minimock.AnyContext, tenantID, partitionID).Return(&model.Partition{
		ID:        partitionID,
		TenantID:  tenantID,
		AliasName: "test-partition",
	}, nil)
	expectedProfile := &model.UserProfile{
		ID:   userProfileID,
		Name: "Alice Bob",
	}
	storage.GetUserProfileByIDAndPartitionAliasMock.Expect(minimock.AnyContext, tenantID, "test-partition", userProfileID).Return(expectedProfile, nil)

	identities := []model.UserIdentity{{UserProfileID: userProfileID}}
	storage.GetUserIdentitiesByProfileIDMock.Expect(minimock.AnyContext, tenantID, partitionID, userProfileID).Return(identities, nil)

	providers := []model.IdentityProvider{
		{ID: uuid.New(), PartitionID: partitionID, IDPType: model.UsernamePasswordIDPType},
		{ID: uuid.New(), PartitionID: 999, IDPType: model.OpenIDConnectIDPType},
	}
	storage.GetEnabledIdentityProvidersMock.Expect(minimock.AnyContext, tenantID).Return(providers, nil)

	dash, err := svc.GetUserProfileDashboard(context.Background(), port.GetUserProfileDashboardCommand{
		TenantID:      tenantID,
		PartitionID:   partitionID,
		UserProfileID: userProfileID,
	})
	if err != nil {
		t.Fatalf("unexpected error in GetUserProfileDashboard: %v", err)
	}
	if !dash.HasPasswordIDP {
		t.Error("expected HasPasswordIDP to be true")
	}
	if len(dash.Providers) != 1 {
		t.Errorf("expected 1 filtered provider for partition %d, got %d", partitionID, len(dash.Providers))
	}
}
