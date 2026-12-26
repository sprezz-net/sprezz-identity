package service_test

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestApplicationService_CreateProfile_PublicEnforcement(t *testing.T) {
	storageMock := portmock.NewStorageMock(t)
	adminStorageMock := portmock.NewAdminStorageMock(t)
	clockMock := portmock.NewMockClock(time.Now())
	cryptoMock := portmock.NewCryptoMock(t)

	tenantID := uuid.New()

	// Assert that when creating a profile with "none" auth method, EnforceRTR is programmatically forced to true.
	adminStorageMock.CreateApplicationProfileMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error {
		assert.Equal(t, tenantID, tenantUUID)
		assert.Equal(t, model.AuthMethodNone, profile.TokenEndpointAuthMethod)
		assert.True(t, profile.EnforceRTR)
		return nil
	})

	svc := service.NewApplicationService(storageMock, adminStorageMock, clockMock, cryptoMock)

	cmd := port.CreateProfileCommand{
		TenantID:                tenantID,
		ProfileName:             "Test Public Profile",
		TokenEndpointAuthMethod: model.AuthMethodNone,
		EnforceRTR:              false, // Will be overridden to true
		SigningAlgorithm:        model.AlgRS256,
		GrantTypes:              []model.GrantType{model.GrantTypeAuthorizationCode},
		ResponseTypes:           []model.ResponseType{model.ResponseTypeCode},
		AccessTokenLifetime:     15 * time.Minute,
		IDTokenLifetime:         15 * time.Minute,
		RefreshTokenLifetime:    24 * time.Hour,
	}

	_, err := svc.CreateProfile(context.Background(), cmd)
	assert.NoError(t, err)
}

func TestApplicationService_CreateApplication_ConfidentialSecretGeneration(t *testing.T) {
	storageMock := portmock.NewStorageMock(t)
	adminStorageMock := portmock.NewAdminStorageMock(t)
	clockMock := portmock.NewMockClock(time.Now())
	cryptoMock := portmock.NewCryptoMock(t)

	tenantID := uuid.New()
	profileID := uuid.New()
	groupID := uuid.New()

	// Track whether our callback actually fired
	deliveryFired := false

	// 1. Storage returns a confidential profile policy template
	adminStorageMock.GetApplicationProfileByIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
		assert.Equal(t, tenantID, tenantUUID)
		assert.Equal(t, profileID, id)
		return &model.ApplicationProfile{
			ID:                      profileID,
			TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
		}, nil
	})

	// 2. Crypto hashes the single-flight plaintext secret string parameter
	cryptoMock.HashCredentialMock.Set(func(secret string) (string, error) {
		assert.NotEmpty(t, secret)
		return "hashed-secret", nil
	})

	// 3. Stub out the atomic transaction infrastructure wrapper pipeline loop cleanly
	storageMock.InTransactionMock.Set(func(ctx context.Context, fn func(txRepo port.Storage) error) error {
		structWrapper := struct {
			port.Storage
			port.AdminStorage
		}{
			Storage:      storageMock,
			AdminStorage: adminStorageMock,
		}

		return fn(structWrapper)
	})

	// 4. AdminStorage saves the transaction-locked application record node entries
	adminStorageMock.CreateApplicationMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, app model.Application) error {
		assert.Equal(t, tenantID, tenantUUID)
		assert.Equal(t, "hashed-secret", *app.ClientSecretHash)
		return nil
	})

	svc := service.NewApplicationService(storageMock, adminStorageMock, clockMock, cryptoMock)

	cmd := port.CreateApplicationCommand{
		TenantID:        tenantID,
		ClientID:        "conf-app",
		ApplicationName: "Confidential App",
		ProfileID:       profileID,
		GroupID:         groupID,
		// Verify secret delivery securely within our single-flight delivery channel hook
		OnDelivery: func(plaintextSecret string) error {
			assert.NotEmpty(t, plaintextSecret)
			deliveryFired = true
			return nil
		},
	}

	// Updated return assignment maps strictly to the 2-value return model tuple signature
	app, err := svc.CreateApplication(context.Background(), cmd)
	assert.NoError(t, err)
	assert.NotNil(t, app)
	assert.True(t, deliveryFired, "expected single-use token delivery handshake execution closure to fire")
}

// =============================================================================
// Profiles: PKCE is forced on for a public client, and a choice for a confidential one
// =============================================================================

func pkceProfileCommand(method model.TokenEndpointAuthMethod, requirePKCE bool) port.CreateProfileCommand {
	return port.CreateProfileCommand{
		TenantID: uuid.New(), ProfileName: "pkce profile", TokenEndpointAuthMethod: method, RequirePKCE: requirePKCE,
		SigningAlgorithm: model.AlgRS256, GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode},
		ResponseTypes:       []model.ResponseType{model.ResponseTypeCode},
		AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour,
	}
}

// createdProfile creates a profile through the service and returns what was stored.
func createdProfile(t *testing.T, cmd port.CreateProfileCommand) model.ApplicationProfile {
	t.Helper()
	adminStorage := portmock.NewAdminStorageMock(t)
	var stored model.ApplicationProfile
	adminStorage.CreateApplicationProfileMock.Set(func(_ context.Context, _ uuid.UUID, p model.ApplicationProfile) error {
		stored = p
		return nil
	})
	svc := service.NewApplicationService(portmock.NewStorageMock(t), adminStorage, portmock.NewMockClock(time.Now()), portmock.NewCryptoMock(t))

	_, err := svc.CreateProfile(context.Background(), cmd)

	assert.NoError(t, err)
	return stored
}

// A public client has no secret, so no setting can switch PKCE off for it.
func TestApplicationService_CreateProfile_APublicClientAlwaysRequiresPKCE(t *testing.T) {
	for _, asked := range []bool{false, true} {
		stored := createdProfile(t, pkceProfileCommand(model.AuthMethodNone, asked))

		assert.True(t, stored.RequirePKCE, "asked=%v", asked)
		assert.True(t, stored.PKCERequired())
		assert.False(t, stored.PKCEUnprotected())
	}
}

func TestApplicationService_CreateProfile_AConfidentialClientFollowsTheSetting(t *testing.T) {
	assert.True(t, createdProfile(t, pkceProfileCommand(model.AuthMethodClientSecretBasic, true)).RequirePKCE)
	assert.False(t, createdProfile(t, pkceProfileCommand(model.AuthMethodClientSecretPost, false)).RequirePKCE)
}

// Changing a confidential client into a public one, or saving a public one with the setting cleared, must not leave PKCE off.
func TestApplicationService_UpdateProfile_APublicClientCannotBeSavedWithoutPKCE(t *testing.T) {
	tenantID, profileID := uuid.New(), uuid.New()
	adminStorage := portmock.NewAdminStorageMock(t)
	adminStorage.GetApplicationProfileByIDMock.Return(&model.ApplicationProfile{ID: profileID, TenantID: tenantID, TokenEndpointAuthMethod: model.AuthMethodClientSecretPost}, nil)
	var saved model.ApplicationProfile
	adminStorage.UpdateApplicationProfileMock.Set(func(_ context.Context, _ uuid.UUID, p model.ApplicationProfile) error {
		saved = p
		return nil
	})
	svc := service.NewApplicationService(portmock.NewStorageMock(t), adminStorage, portmock.NewMockClock(time.Now()), portmock.NewCryptoMock(t))

	err := svc.UpdateProfile(context.Background(), port.UpdateProfileCommand{
		TenantID: tenantID, ID: profileID, ProfileName: "now public", TokenEndpointAuthMethod: model.AuthMethodNone, RequirePKCE: false,
		SigningAlgorithm: model.AlgRS256, GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode}, ResponseTypes: []model.ResponseType{model.ResponseTypeCode},
		AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour,
	})

	assert.NoError(t, err)
	assert.True(t, saved.RequirePKCE, "the request cleared it; the service put it back")
}

func TestApplicationService_UpdateProfile_AConfidentialClientCanSwitchItOnAndOff(t *testing.T) {
	for _, want := range []bool{true, false} {
		tenantID, profileID := uuid.New(), uuid.New()
		adminStorage := portmock.NewAdminStorageMock(t)
		adminStorage.GetApplicationProfileByIDMock.Return(&model.ApplicationProfile{ID: profileID, TenantID: tenantID, TokenEndpointAuthMethod: model.AuthMethodClientSecretPost}, nil)
		var saved model.ApplicationProfile
		adminStorage.UpdateApplicationProfileMock.Set(func(_ context.Context, _ uuid.UUID, p model.ApplicationProfile) error {
			saved = p
			return nil
		})
		svc := service.NewApplicationService(portmock.NewStorageMock(t), adminStorage, portmock.NewMockClock(time.Now()), portmock.NewCryptoMock(t))

		err := svc.UpdateProfile(context.Background(), port.UpdateProfileCommand{
			TenantID: tenantID, ID: profileID, ProfileName: "confidential", TokenEndpointAuthMethod: model.AuthMethodClientSecretPost, RequirePKCE: want,
			SigningAlgorithm: model.AlgRS256, GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode}, ResponseTypes: []model.ResponseType{model.ResponseTypeCode},
			AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour,
		})

		assert.NoError(t, err)
		assert.Equal(t, want, saved.RequirePKCE)
	}
}
