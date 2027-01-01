package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	svc, _ := newAppService(storageMock, adminStorageMock, clockMock, cryptoMock)

	cmd := port.CreateProfileCommand{
		Actor: actorOf(tenantID), TenantID: tenantID,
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

	svc, _ := newAppService(storageMock, adminStorageMock, clockMock, cryptoMock)

	cmd := port.CreateApplicationCommand{
		Actor: actorOf(tenantID), TenantID: tenantID,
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
	tenantID := uuid.New()
	return port.CreateProfileCommand{
		Actor: actorOf(tenantID), TenantID: tenantID, ProfileName: "pkce profile", TokenEndpointAuthMethod: method, RequirePKCE: requirePKCE,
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
	svc, _ := newAppService(portmock.NewStorageMock(t), adminStorage, portmock.NewMockClock(time.Now()), portmock.NewCryptoMock(t))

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
	svc, _ := newAppService(portmock.NewStorageMock(t), adminStorage, portmock.NewMockClock(time.Now()), portmock.NewCryptoMock(t))

	err := svc.UpdateProfile(context.Background(), port.UpdateProfileCommand{
		Actor: actorOf(tenantID), TenantID: tenantID, ID: profileID, ProfileName: "now public", TokenEndpointAuthMethod: model.AuthMethodNone, RequirePKCE: false,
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
		svc, _ := newAppService(portmock.NewStorageMock(t), adminStorage, portmock.NewMockClock(time.Now()), portmock.NewCryptoMock(t))

		err := svc.UpdateProfile(context.Background(), port.UpdateProfileCommand{
			Actor: actorOf(tenantID), TenantID: tenantID, ID: profileID, ProfileName: "confidential", TokenEndpointAuthMethod: model.AuthMethodClientSecretPost, RequirePKCE: want,
			SigningAlgorithm: model.AlgRS256, GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode}, ResponseTypes: []model.ResponseType{model.ResponseTypeCode},
			AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour,
		})

		assert.NoError(t, err)
		assert.Equal(t, want, saved.RequirePKCE)
	}
}

// What the service does when the storage or the hashing fails: every failure is reported, wrapped so that the cause can
// still be told, and nothing after it is attempted.

var errBoom = errors.New("boom")

type failingApps struct {
	svc      *service.ApplicationService
	storage  *portmock.StorageMock
	admin    *portmock.AdminStorageMock
	crypto   *portmock.CryptoMock
	tenantID uuid.UUID
}

func newFailingApps(t *testing.T) *failingApps {
	t.Helper()
	storage, admin, crypto := portmock.NewStorageMock(t), portmock.NewAdminStorageMock(t), portmock.NewCryptoMock(t)
	return &failingApps{
		svc:     newAppServiceOnly(storage, admin, portmock.NewMockClock(time.Now()), crypto),
		storage: storage, admin: admin, crypto: crypto, tenantID: uuid.New(),
	}
}

// confidentialApp makes the storage find a confidential application that is not a system one.
func (f *failingApps) confidentialApp() {
	f.storage.GetApplicationByClientIDMock.Optional().Return(
		&model.Application{ClientID: "c"}, &model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodClientSecretPost}, &model.ApplicationGroup{}, nil)
}

// inTransactionWith runs the transaction body on the given storage, which is what decides if it is an admin storage.
func (f *failingApps) inTransactionWith(tx port.Storage) {
	f.storage.InTransactionMock.Optional().Set(func(_ context.Context, fn func(port.Storage) error) error { return fn(tx) })
}

func (f *failingApps) txOfAdmin() port.Storage {
	return struct {
		port.Storage
		port.AdminStorage
	}{f.storage, f.admin}
}

func TestApplicationService_Dashboard_ListsStaticAndDynamicApplicationsWithProfilesAndGroups(t *testing.T) {
	f := newFailingApps(t)
	static := []model.ApplicationSummary{{ClientID: "s1"}}
	dynamic := []model.ApplicationSummary{{ClientID: "d1", IsDynamic: true}}
	profiles := []model.ApplicationProfile{{ProfileName: "p"}}
	groups := []model.ApplicationGroup{{GroupName: "g"}}
	f.admin.GetStaticApplicationsSummaryMock.Return(static, nil)
	f.admin.GetDynamicApplicationsSummaryMock.Return(dynamic, nil)
	f.admin.GetApplicationProfilesMock.Return(profiles, nil)
	f.admin.GetApplicationGroupsMock.Return(groups, nil)

	all, gotProfiles, gotGroups, err := f.svc.GetApplicationDashboard(context.Background(), f.tenantID)

	require.NoError(t, err)
	assert.Equal(t, []model.ApplicationSummary{{ClientID: "s1"}, {ClientID: "d1", IsDynamic: true}}, all, "static first, then dynamic")
	assert.Equal(t, profiles, gotProfiles)
	assert.Equal(t, groups, gotGroups)
	assert.Len(t, static, 1, "the list of the storage is not appended to")
}

func TestApplicationService_Dashboard_ReportsWhichReadFailed(t *testing.T) {
	stages := []struct {
		name    string
		fail    func(*failingApps)
		message string
	}{
		{"static", func(f *failingApps) { f.admin.GetStaticApplicationsSummaryMock.Return(nil, errBoom) }, "static applications"},
		{"dynamic", func(f *failingApps) {
			f.admin.GetStaticApplicationsSummaryMock.Return(nil, nil)
			f.admin.GetDynamicApplicationsSummaryMock.Return(nil, errBoom)
		}, "dynamic applications"},
		{"profiles", func(f *failingApps) {
			f.admin.GetStaticApplicationsSummaryMock.Return(nil, nil)
			f.admin.GetDynamicApplicationsSummaryMock.Return(nil, nil)
			f.admin.GetApplicationProfilesMock.Return(nil, errBoom)
		}, "application profiles"},
		{"groups", func(f *failingApps) {
			f.admin.GetStaticApplicationsSummaryMock.Return(nil, nil)
			f.admin.GetDynamicApplicationsSummaryMock.Return(nil, nil)
			f.admin.GetApplicationProfilesMock.Return(nil, nil)
			f.admin.GetApplicationGroupsMock.Return(nil, errBoom)
		}, "application groups"},
	}
	for _, tc := range stages {
		t.Run(tc.name, func(t *testing.T) {
			f := newFailingApps(t)
			tc.fail(f)

			_, _, _, err := f.svc.GetApplicationDashboard(context.Background(), f.tenantID)

			assert.ErrorIs(t, err, errBoom)
			assert.ErrorContains(t, err, tc.message)
		})
	}
}

func TestApplicationService_TheReadsPassThroughWhatTheStorageSaysAndFails(t *testing.T) {
	f := newFailingApps(t)
	profile, group := &model.ApplicationProfile{ProfileName: "p"}, &model.ApplicationGroup{GroupName: "g"}
	id := uuid.New()
	f.admin.GetApplicationProfilesMock.Return([]model.ApplicationProfile{*profile}, nil)
	f.admin.GetApplicationProfileByIDMock.Return(profile, nil)
	f.admin.GetApplicationGroupsMock.Return([]model.ApplicationGroup{*group}, nil)
	f.admin.GetApplicationGroupByIDMock.Return(group, nil)
	f.storage.GetApplicationByClientIDMock.Return(&model.Application{ClientID: "c"}, profile, group, nil)

	profiles, err := f.svc.GetProfiles(context.Background(), f.tenantID)
	require.NoError(t, err)
	gotProfile, err := f.svc.GetProfile(context.Background(), f.tenantID, id)
	require.NoError(t, err)
	groups, err := f.svc.GetGroups(context.Background(), f.tenantID)
	require.NoError(t, err)
	gotGroup, err := f.svc.GetGroup(context.Background(), f.tenantID, id)
	require.NoError(t, err)
	details, err := f.svc.GetApplication(context.Background(), f.tenantID, "c")
	require.NoError(t, err)

	assert.Equal(t, "p", profiles[0].ProfileName)
	assert.Same(t, profile, gotProfile)
	assert.Equal(t, "g", groups[0].GroupName)
	assert.Same(t, group, gotGroup)
	assert.Same(t, profile, details.ApplicationProfile)
	assert.Same(t, group, details.ApplicationGroup)
	assert.Equal(t, "c", details.Application.ClientID)
}

func TestApplicationService_TheReadsReportAFailureOfTheStorage(t *testing.T) {
	f := newFailingApps(t)
	f.admin.GetApplicationProfilesMock.Return(nil, errBoom)
	f.admin.GetApplicationProfileByIDMock.Return(nil, errBoom)
	f.admin.GetApplicationGroupsMock.Return(nil, errBoom)
	f.admin.GetApplicationGroupByIDMock.Return(nil, errBoom)
	f.storage.GetApplicationByClientIDMock.Return(nil, nil, nil, errBoom)

	_, e1 := f.svc.GetProfiles(context.Background(), f.tenantID)
	_, e2 := f.svc.GetProfile(context.Background(), f.tenantID, uuid.New())
	_, e3 := f.svc.GetGroups(context.Background(), f.tenantID)
	_, e4 := f.svc.GetGroup(context.Background(), f.tenantID, uuid.New())
	_, e5 := f.svc.GetApplicationDetails(context.Background(), f.tenantID, "c")

	for i, err := range []error{e1, e2, e3, e4, e5} {
		assert.ErrorIs(t, err, errBoom, "read %d", i+1)
	}
}

func TestApplicationService_CreateApplication_ReportsEachStepThatFails(t *testing.T) {
	confidential := &model.ApplicationProfile{TokenEndpointAuthMethod: model.AuthMethodClientSecretPost}
	cmd := func(f *failingApps) port.CreateApplicationCommand {
		return port.CreateApplicationCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c", OnDelivery: func(string) error { return nil }}
	}
	cases := []struct {
		name    string
		arrange func(*failingApps)
		message string
	}{
		{"profile lookup", func(f *failingApps) { f.admin.GetApplicationProfileByIDMock.Return(nil, errBoom) }, "resolving application profile"},
		{"hashing", func(f *failingApps) {
			f.admin.GetApplicationProfileByIDMock.Return(confidential, nil)
			f.crypto.HashCredentialMock.Return("", errBoom)
		}, "hash secure client secret"},
		{"saving", func(f *failingApps) {
			f.admin.GetApplicationProfileByIDMock.Return(confidential, nil)
			f.crypto.HashCredentialMock.Return("h", nil)
			f.inTransactionWith(f.txOfAdmin())
			f.admin.CreateApplicationMock.Return(errBoom)
		}, "persisting application metadata"},
		{"a transaction without the admin storage", func(f *failingApps) {
			f.admin.GetApplicationProfileByIDMock.Return(confidential, nil)
			f.crypto.HashCredentialMock.Return("h", nil)
			f.inTransactionWith(f.storage)
		}, "type assertion failure"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFailingApps(t)
			tc.arrange(f)

			app, err := f.svc.CreateApplication(context.Background(), cmd(f))

			assert.ErrorContains(t, err, tc.message)
			assert.Nil(t, app)
		})
	}
}

func TestApplicationService_TheChangesToAnApplicationReportEachStepThatFails(t *testing.T) {
	bg := context.Background()

	t.Run("update: lookup", func(t *testing.T) {
		f := newFailingApps(t)
		f.storage.GetApplicationByClientIDMock.Return(nil, nil, nil, errBoom)
		assert.ErrorContains(t, f.svc.UpdateApplication(bg, port.UpdateApplicationCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c"}), "locating existing application")
	})
	t.Run("update: saving", func(t *testing.T) {
		f := newFailingApps(t)
		f.confidentialApp()
		f.admin.UpdateApplicationMock.Return(errBoom)
		assert.ErrorContains(t, f.svc.UpdateApplication(bg, port.UpdateApplicationCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c"}), "updating application")
	})
	t.Run("delete: lookup", func(t *testing.T) {
		f := newFailingApps(t)
		f.storage.GetApplicationByClientIDMock.Return(nil, nil, nil, errBoom)
		assert.ErrorContains(t, f.svc.DeleteApplication(bg, port.DeleteApplicationCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c"}), "locating application for removal")
	})
	t.Run("delete: removing", func(t *testing.T) {
		f := newFailingApps(t)
		f.confidentialApp()
		f.admin.DeleteApplicationMock.Return(errBoom)
		assert.ErrorContains(t, f.svc.DeleteApplication(bg, port.DeleteApplicationCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c"}), "application removal")
	})
	t.Run("toggle: lookup", func(t *testing.T) {
		f := newFailingApps(t)
		f.storage.GetApplicationByClientIDMock.Return(nil, nil, nil, errBoom)
		_, err := f.svc.ToggleApplicationStatus(bg, port.ToggleApplicationStatusCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c"})
		assert.ErrorContains(t, err, "application for status toggle")
	})
	t.Run("toggle: saving", func(t *testing.T) {
		f := newFailingApps(t)
		f.confidentialApp()
		f.admin.UpdateApplicationMock.Return(errBoom)
		_, err := f.svc.ToggleApplicationStatus(bg, port.ToggleApplicationStatusCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c"})
		assert.ErrorContains(t, err, "persisting application status toggle")
	})
}

func TestApplicationService_ResetApplicationSecret_ReportsEachStepThatFails(t *testing.T) {
	bg := context.Background()
	reset := func(f *failingApps) error {
		return f.svc.ResetApplicationSecret(bg, port.ResetApplicationSecretCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ClientID: "c", OnDelivery: func(string) error { return nil }})
	}

	t.Run("hashing", func(t *testing.T) {
		f := newFailingApps(t)
		f.confidentialApp()
		f.crypto.HashCredentialMock.Return("", errBoom)
		assert.ErrorContains(t, reset(f), "hash generated secret")
	})
	t.Run("saving", func(t *testing.T) {
		f := newFailingApps(t)
		f.confidentialApp()
		f.crypto.HashCredentialMock.Return("h", nil)
		f.inTransactionWith(f.txOfAdmin())
		f.admin.UpdateApplicationMock.Return(errBoom)
		assert.ErrorContains(t, reset(f), "persist updated application secret")
	})
	t.Run("a transaction without the admin storage", func(t *testing.T) {
		f := newFailingApps(t)
		f.confidentialApp()
		f.crypto.HashCredentialMock.Return("h", nil)
		f.inTransactionWith(f.storage)
		assert.ErrorContains(t, reset(f), "type assertion failure")
	})
}

func TestApplicationService_TheProfilesAndGroupsReportEachStepThatFails(t *testing.T) {
	bg := context.Background()
	validProfile := func(f *failingApps) port.CreateProfileCommand {
		cmd := pkceProfileCommand(model.AuthMethodClientSecretPost, false)
		cmd.TenantID, cmd.Actor = f.tenantID, actorOf(f.tenantID)
		return cmd
	}
	validGroup := func(f *failingApps) port.CreateGroupCommand {
		return port.CreateGroupCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, GroupName: "g", RedirectURIs: []string{"https://app.example.com/cb"}, AllowedIDPIDs: []uuid.UUID{uuid.New()},
		}
	}

	t.Run("create profile: invalid", func(t *testing.T) {
		f := newFailingApps(t)
		cmd := validProfile(f)
		cmd.ProfileName = "  "
		_, err := f.svc.CreateProfile(bg, cmd)
		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "profile_name")
	})
	t.Run("create profile: saving", func(t *testing.T) {
		f := newFailingApps(t)
		f.admin.CreateApplicationProfileMock.Return(errBoom)
		p, err := f.svc.CreateProfile(bg, validProfile(f))
		assert.ErrorIs(t, err, errBoom)
		assert.Nil(t, p)
	})
	t.Run("update profile: lookup", func(t *testing.T) {
		f := newFailingApps(t)
		f.admin.GetApplicationProfileByIDMock.Return(nil, errBoom)
		err := f.svc.UpdateProfile(bg, port.UpdateProfileCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: uuid.New()})
		assert.ErrorContains(t, err, "locating existing profile")
		assert.ErrorIs(t, err, errBoom)
	})
	t.Run("create group: saving", func(t *testing.T) {
		f := newFailingApps(t)
		cmd := validGroup(f)
		f.storage.GetIdentityProvidersByUUIDsMock.Return([]model.IdentityProvider{{ID: cmd.AllowedIDPIDs[0], IDPType: model.OpenIDConnectIDPType}}, nil)
		f.admin.CreateApplicationGroupMock.Return(errBoom)
		g, err := f.svc.CreateGroup(bg, cmd)
		assert.ErrorIs(t, err, errBoom)
		assert.Nil(t, g)
	})
	t.Run("update group: saving", func(t *testing.T) {
		f := newFailingApps(t)
		idp := uuid.New()
		f.admin.GetApplicationGroupByIDMock.Return(&model.ApplicationGroup{GroupName: "g"}, nil)
		f.storage.GetIdentityProvidersByUUIDsMock.Return([]model.IdentityProvider{{ID: idp, IDPType: model.OpenIDConnectIDPType}}, nil)
		f.admin.UpdateApplicationGroupMock.Return(errBoom)
		err := f.svc.UpdateGroup(bg, port.UpdateGroupCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: uuid.New(), GroupName: "g", RedirectURIs: []string{"https://app.example.com/cb"}, AllowedIDPIDs: []uuid.UUID{idp},
		})
		assert.ErrorIs(t, err, errBoom)
	})
	t.Run("group sign-in methods: lookup", func(t *testing.T) {
		f := newFailingApps(t)
		f.storage.GetIdentityProvidersByUUIDsMock.Return(nil, errBoom)
		_, err := f.svc.CreateGroup(bg, validGroup(f))
		assert.ErrorContains(t, err, "resolving group identity providers")
		assert.ErrorIs(t, err, errBoom)
	})
	t.Run("delete group: usage check", func(t *testing.T) {
		f := newFailingApps(t)
		f.admin.GetApplicationGroupByIDMock.Return(&model.ApplicationGroup{}, nil)
		f.admin.GetApplicationsByGroupMock.Return(nil, errBoom)
		err := f.svc.DeleteGroup(bg, port.DeleteGroupCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: uuid.New()})
		assert.ErrorContains(t, err, "checking group usage")
		assert.ErrorIs(t, err, errBoom)
	})
	t.Run("delete profile: lookup", func(t *testing.T) {
		f := newFailingApps(t)
		f.admin.GetApplicationProfileByIDMock.Return(nil, errBoom)
		err := f.svc.DeleteProfile(bg, port.DeleteProfileCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: uuid.New()})
		assert.ErrorContains(t, err, "locating profile for removal")
	})
	t.Run("delete profile: usage check", func(t *testing.T) {
		f := newFailingApps(t)
		f.admin.GetApplicationProfileByIDMock.Return(&model.ApplicationProfile{}, nil)
		f.admin.GetApplicationsByProfileMock.Return(nil, errBoom)
		err := f.svc.DeleteProfile(bg, port.DeleteProfileCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: uuid.New()})
		assert.ErrorContains(t, err, "checking profile usage")
		assert.ErrorIs(t, err, errBoom)
	})
}
