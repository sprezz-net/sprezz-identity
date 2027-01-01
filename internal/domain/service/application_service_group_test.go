package service_test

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

func (f *appServiceFixture) stubGroup(group model.ApplicationGroup) {
	f.admin.GetApplicationGroupByIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error) {
		return &group, nil
	})
}

func (f *appServiceFixture) stubProviders(providers ...model.IdentityProvider) {
	f.storage.GetIdentityProvidersByUUIDsMock.Set(func(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]model.IdentityProvider, error) {
		return providers, nil
	})
}

func TestApplicationService_SystemProfile_IsProtected(t *testing.T) {
	f := newAppServiceFixture(t)
	profileID := uuid.New()

	f.admin.GetApplicationProfileByIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
		return &model.ApplicationProfile{ID: profileID, IsSystem: true}, nil
	})

	err := f.svc.UpdateProfile(context.Background(), port.UpdateProfileCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: profileID})
	assert.ErrorIs(t, err, port.ErrSystemManaged)
}

func TestApplicationService_UpdateProfile_PreservesEnabledState(t *testing.T) {
	f := newAppServiceFixture(t)
	profileID := uuid.New()

	f.admin.GetApplicationProfileByIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
		return &model.ApplicationProfile{ID: profileID, IsEnabled: false}, nil
	})
	f.admin.UpdateApplicationProfileMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, p model.ApplicationProfile) error {
		assert.False(t, p.IsEnabled)
		return nil
	})

	err := f.svc.UpdateProfile(context.Background(), port.UpdateProfileCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		ID:                      profileID,
		ProfileName:             "web",
		TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
		SigningAlgorithm:        model.AlgRS256,
		AccessTokenLifetime:     15 * time.Minute,
		IDTokenLifetime:         15 * time.Minute,
		RefreshTokenLifetime:    24 * time.Hour,
	})
	require.NoError(t, err)
}

func TestApplicationService_LocalAdminGroup_IsFullyLocked(t *testing.T) {
	f := newAppServiceFixture(t)
	groupID := uuid.New()
	f.stubGroup(model.ApplicationGroup{ID: groupID, GroupName: model.LocalAdminUIGroupName, IsSystem: true})

	err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		ID:            groupID,
		AllowedIDPIDs: []uuid.UUID{uuid.New()},
	})
	assert.ErrorIs(t, err, port.ErrSystemManaged)
}

func TestApplicationService_AdminGroup_AllowsOnlyFederatedIDPChanges(t *testing.T) {
	f := newAppServiceFixture(t)
	groupID := uuid.New()
	oldSSO := uuid.New()
	newSSO := uuid.New()

	existing := model.ApplicationGroup{
		ID:            groupID,
		GroupName:     model.AdminUIGroupName,
		IsSystem:      true,
		IsEnabled:     true,
		RedirectURIs:  []string{"https://admin.example/callback"},
		AllowedIDPIDs: []uuid.UUID{oldSSO},
		DefaultIDPID:  &oldSSO,
	}
	f.stubGroup(existing)
	f.stubProviders(
		model.IdentityProvider{ID: oldSSO, IDPType: model.OpenIDConnectIDPType},
		model.IdentityProvider{ID: newSSO, IDPType: model.OpenIDConnectIDPType},
	)

	f.admin.UpdateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		assert.ElementsMatch(t, []uuid.UUID{oldSSO, newSSO}, g.AllowedIDPIDs)
		// Everything other than the sign-in methods keeps its provisioned value.
		assert.Equal(t, existing.GroupName, g.GroupName)
		assert.Equal(t, existing.RedirectURIs, g.RedirectURIs)
		assert.True(t, g.IsSystem)
		return nil
	})

	err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		ID:            groupID,
		GroupName:     "attempted rename",
		RedirectURIs:  []string{"https://evil.example/callback"},
		AllowedIDPIDs: []uuid.UUID{oldSSO, newSSO},
		DefaultIDPID:  &oldSSO,
	})
	require.NoError(t, err)
}

func TestApplicationService_AdminGroup_RejectsLocalAndEmpty(t *testing.T) {
	groupID := uuid.New()
	localID := uuid.New()

	tests := []struct {
		name      string
		allowed   []uuid.UUID
		providers []model.IdentityProvider
	}{
		{
			name:      "local accounts are not allowed",
			allowed:   []uuid.UUID{localID},
			providers: []model.IdentityProvider{{ID: localID, IDPType: model.UsernamePasswordIDPType}},
		},
		{name: "last sign-in method cannot be removed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAppServiceFixture(t)
			f.stubGroup(model.ApplicationGroup{ID: groupID, GroupName: model.AdminUIGroupName, IsSystem: true})
			if len(tt.providers) > 0 {
				f.stubProviders(tt.providers...)
			}

			err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{
				Actor: actorOf(f.tenantID), TenantID: f.tenantID,
				ID:            groupID,
				AllowedIDPIDs: tt.allowed,
			})

			var verr *port.ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, "allowed_idps")
		})
	}
}

func TestApplicationService_CreateGroup_PersistsNormalizedContent(t *testing.T) {
	f := newAppServiceFixture(t)
	ssoID := uuid.New()
	f.stubProviders(model.IdentityProvider{ID: ssoID, IDPType: model.OpenIDConnectIDPType})

	f.admin.CreateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		assert.Equal(t, "https://b.example.com/cb", g.RedirectURI, "the default redirect URI must be persisted")
		assert.Equal(t, []string{"https://a.example.com/cb", "https://b.example.com/cb"}, g.RedirectURIs)
		assert.Equal(t, "https://app.example.com/logout", g.FrontChannelLogoutURI)
		assert.NotNil(t, g.AllowedAudiences)
		assert.Equal(t, "partners", g.GroupName)
		return nil
	})

	_, err := f.svc.CreateGroup(context.Background(), port.CreateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		GroupName:             "  partners ",
		DefaultRedirectURI:    "https://b.example.com/cb",
		RedirectURIs:          []string{"https://a.example.com/cb", "https://b.example.com/cb", "https://a.example.com/cb"},
		FrontChannelLogoutURI: "https://app.example.com/logout",
		AllowedIDPIDs:         []uuid.UUID{ssoID},
	})
	require.NoError(t, err)
}

func TestApplicationService_CreateGroup_RejectsInvalidContentBeforeStorage(t *testing.T) {
	f := newAppServiceFixture(t)
	f.admin.CreateApplicationGroupMock.Optional().Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		t.Error("an invalid group must not be stored")
		return nil
	})

	_, err := f.svc.CreateGroup(context.Background(), port.CreateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		GroupName:     "bad",
		RedirectURIs:  []string{"http://app.example.com/cb", "https://*.example.com/cb"},
		AllowedIDPIDs: []uuid.UUID{uuid.New()},
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "redirect_uris")
}

func TestApplicationService_UpdateGroup_PersistsDefaultRedirect(t *testing.T) {
	f := newAppServiceFixture(t)
	groupID := uuid.New()
	ssoID := uuid.New()
	f.stubGroup(model.ApplicationGroup{ID: groupID, GroupName: "partners", IsEnabled: true})
	f.stubProviders(model.IdentityProvider{ID: ssoID, IDPType: model.OpenIDConnectIDPType})

	f.admin.UpdateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		assert.Equal(t, "https://a.example.com/cb", g.RedirectURI, "an unset default falls back to the first redirect URI")
		assert.Equal(t, []string{"openid"}, g.DefaultScopes)
		return nil
	})

	err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		ID:            groupID,
		GroupName:     "partners",
		RedirectURIs:  []string{"https://a.example.com/cb"},
		AllowedScopes: []string{"openid", "email"},
		DefaultScopes: []string{"openid"},
		AllowedIDPIDs: []uuid.UUID{ssoID},
	})
	require.NoError(t, err)
}

func TestApplicationService_UpdateGroup_RejectsDefaultScopeOutsideAllowed(t *testing.T) {
	f := newAppServiceFixture(t)
	groupID := uuid.New()
	f.stubGroup(model.ApplicationGroup{ID: groupID, GroupName: "partners"})

	err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		ID:            groupID,
		AllowedScopes: []string{"openid"},
		DefaultScopes: []string{"email"},
		AllowedIDPIDs: []uuid.UUID{uuid.New()},
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "default_scopes")
}

func TestApplicationService_UpdateGroup_KeepsLocalIDPAndEnabledState(t *testing.T) {
	f := newAppServiceFixture(t)
	groupID := uuid.New()
	localID := uuid.New()
	ssoID := uuid.New()

	f.stubGroup(model.ApplicationGroup{ID: groupID, GroupName: "partners", IsEnabled: false})
	f.stubProviders(
		model.IdentityProvider{ID: localID, IDPType: model.UsernamePasswordIDPType},
		model.IdentityProvider{ID: ssoID, IDPType: model.OpenIDConnectIDPType},
	)

	f.admin.UpdateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		assert.Contains(t, g.AllowedIDPIDs, localID, "local login must survive an edit that posts the real local IdP UUID")
		assert.False(t, g.IsEnabled, "a plain edit must not re-enable a disabled group")
		return nil
	})

	err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		ID:            groupID,
		GroupName:     "partners",
		AllowedIDPIDs: []uuid.UUID{localID, ssoID},
		DefaultIDPID:  &localID,
	})
	require.NoError(t, err)
}

func TestApplicationService_CreateGroup_Validation(t *testing.T) {
	knownID := uuid.New()
	otherID := uuid.New()

	tests := []struct {
		name    string
		allowed []uuid.UUID
		def     *uuid.UUID
		field   string
	}{
		{name: "requires at least one provider", field: "allowed_idps"},
		{name: "rejects unknown provider", allowed: []uuid.UUID{knownID, uuid.New()}, field: "allowed_idps"},
		{name: "default must be allowed", allowed: []uuid.UUID{knownID}, def: &otherID, field: "default_idp_id"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAppServiceFixture(t)
			// An empty selection is rejected before any provider lookup happens.
			if len(tt.allowed) > 0 {
				f.stubProviders(model.IdentityProvider{ID: knownID, IDPType: model.OpenIDConnectIDPType})
			}

			_, err := f.svc.CreateGroup(context.Background(), port.CreateGroupCommand{
				Actor: actorOf(f.tenantID), TenantID: f.tenantID,
				GroupName:     "new-group",
				AllowedIDPIDs: tt.allowed,
				DefaultIDPID:  tt.def,
			})

			var verr *port.ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, tt.field)
		})
	}
}

func TestApplicationService_CreateGroup_NilUUIDDefaultIsDropped(t *testing.T) {
	f := newAppServiceFixture(t)
	knownID := uuid.New()
	nilID := uuid.Nil
	f.stubProviders(model.IdentityProvider{ID: knownID, IDPType: model.OpenIDConnectIDPType})

	f.admin.CreateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		assert.Nil(t, g.DefaultIDPID, "uuid.Nil must never be persisted as a default provider")
		return nil
	})

	_, err := f.svc.CreateGroup(context.Background(), port.CreateGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID,
		GroupName:     "new-group",
		AllowedIDPIDs: []uuid.UUID{knownID},
		DefaultIDPID:  &nilID,
	})
	require.NoError(t, err)
}

func TestApplicationService_UpdateGroup_NotFound(t *testing.T) {
	f := newAppServiceFixture(t)
	f.admin.GetApplicationGroupByIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error) {
		return nil, port.ErrGroupNotFound
	})

	err := f.svc.UpdateGroup(context.Background(), port.UpdateGroupCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: uuid.New()})
	assert.ErrorIs(t, err, port.ErrGroupNotFound)
}
