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

func storedGroup(ssoID uuid.UUID) model.ApplicationGroup {
	return model.ApplicationGroup{
		ID:                     uuid.New(),
		GroupName:              "partners",
		IsEnabled:              true,
		RedirectURI:            "https://a.example.com/cb",
		RedirectURIs:           []string{"https://a.example.com/cb"},
		PostLogoutRedirectURIs: []string{"https://a.example.com/bye"},
		FrontChannelLogoutURI:  "https://a.example.com/front",
		AllowedScopes:          []string{"openid", "email"},
		DefaultScopes:          []string{"openid"},
		AllowedAudiences:       []string{"https://api.example.com"},
		AllowedIDPIDs:          []uuid.UUID{ssoID},
		DefaultIDPID:           &ssoID,
	}
}

func TestApplicationService_PatchGroup_TouchesOnlyTheSubmittedSection(t *testing.T) {
	ssoID := uuid.New()

	tests := []struct {
		name  string
		patch port.PatchGroupCommand
		check func(t *testing.T, before, after model.ApplicationGroup)
	}{
		{
			name:  "general",
			patch: port.PatchGroupCommand{Section: port.GroupSectionGeneral, GroupName: "renamed", IsEnabled: false},
			check: func(t *testing.T, before, after model.ApplicationGroup) {
				assert.Equal(t, "renamed", after.GroupName)
				assert.False(t, after.IsEnabled)
				assert.Equal(t, before.RedirectURIs, after.RedirectURIs)
				assert.Equal(t, before.AllowedScopes, after.AllowedScopes)
			},
		},
		{
			name: "redirects",
			patch: port.PatchGroupCommand{
				Section:            port.GroupSectionRedirects,
				RedirectURIs:       []string{"https://b.example.com/cb", "https://c.example.com/cb"},
				DefaultRedirectURI: "https://c.example.com/cb",
			},
			check: func(t *testing.T, before, after model.ApplicationGroup) {
				assert.Equal(t, []string{"https://b.example.com/cb", "https://c.example.com/cb"}, after.RedirectURIs)
				assert.Equal(t, "https://c.example.com/cb", after.RedirectURI)
				assert.Equal(t, before.GroupName, after.GroupName)
				assert.Equal(t, before.PostLogoutRedirectURIs, after.PostLogoutRedirectURIs)
			},
		},
		{
			name: "logout",
			patch: port.PatchGroupCommand{
				Section:                port.GroupSectionLogout,
				PostLogoutRedirectURIs: []string{"https://z.example.com/bye"},
				BackChannelLogoutURI:   "https://z.example.com/back",
			},
			check: func(t *testing.T, before, after model.ApplicationGroup) {
				assert.Equal(t, []string{"https://z.example.com/bye"}, after.PostLogoutRedirectURIs)
				assert.Equal(t, "https://z.example.com/back", after.BackChannelLogoutURI)
				assert.Empty(t, after.FrontChannelLogoutURI, "a cleared field is cleared")
				assert.Equal(t, before.RedirectURIs, after.RedirectURIs)
			},
		},
		{
			name: "scopes",
			patch: port.PatchGroupCommand{
				Section:       port.GroupSectionScopes,
				AllowedScopes: []string{"openid", "profile"},
				DefaultScopes: []string{"profile"},
			},
			check: func(t *testing.T, before, after model.ApplicationGroup) {
				assert.Equal(t, []string{"openid", "profile"}, after.AllowedScopes)
				assert.Equal(t, []string{"profile"}, after.DefaultScopes)
				assert.Empty(t, after.AllowedAudiences, "an empty audience list clears the audiences")
				assert.Equal(t, before.RedirectURIs, after.RedirectURIs)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAppServiceFixture(t)
			before := storedGroup(ssoID)
			f.stubGroup(before)
			f.stubProviders(model.IdentityProvider{ID: ssoID, IDPType: model.OpenIDConnectIDPType})

			var after model.ApplicationGroup
			f.admin.UpdateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
				after = g
				return nil
			})

			tt.patch.TenantID, tt.patch.ID, tt.patch.Actor = f.tenantID, before.ID, actorOf(f.tenantID)
			require.NoError(t, f.svc.PatchGroup(context.Background(), tt.patch))
			tt.check(t, before, after)
			assert.Equal(t, []uuid.UUID{ssoID}, after.AllowedIDPIDs, "the sign-in methods are never touched by other sections")
		})
	}
}

func TestApplicationService_PatchGroup_ValidatesLikeAFullSave(t *testing.T) {
	f := newAppServiceFixture(t)
	before := storedGroup(uuid.New())
	f.stubGroup(before)
	f.admin.UpdateApplicationGroupMock.Optional().Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
		t.Error("an invalid section must not be stored")
		return nil
	})

	err := f.svc.PatchGroup(context.Background(), port.PatchGroupCommand{
		Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.GroupSectionRedirects,
		RedirectURIs: []string{"http://insecure.example.com/cb"},
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "redirect_uris")
}

func TestApplicationService_PatchGroup_SystemGroupsOnlyAcceptSignIn(t *testing.T) {
	ssoID, newSSO := uuid.New(), uuid.New()
	f := newAppServiceFixture(t)
	system := storedGroup(ssoID)
	system.IsSystem = true
	system.GroupName = model.AdminUIGroupName
	f.stubGroup(system)
	f.stubProviders(
		model.IdentityProvider{ID: ssoID, IDPType: model.OpenIDConnectIDPType},
		model.IdentityProvider{ID: newSSO, IDPType: model.OpenIDConnectIDPType},
	)

	t.Run("other sections are refused", func(t *testing.T) {
		err := f.svc.PatchGroup(context.Background(), port.PatchGroupCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: system.ID, Section: port.GroupSectionRedirects, RedirectURIs: []string{"https://evil.example/cb"},
		})
		assert.ErrorIs(t, err, port.ErrSystemManaged)
	})

	t.Run("sign-in is accepted", func(t *testing.T) {
		f.admin.UpdateApplicationGroupMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, g model.ApplicationGroup) error {
			assert.ElementsMatch(t, []uuid.UUID{ssoID, newSSO}, g.AllowedIDPIDs)
			assert.Equal(t, system.RedirectURIs, g.RedirectURIs)
			return nil
		})
		err := f.svc.PatchGroup(context.Background(), port.PatchGroupCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: system.ID, Section: port.GroupSectionSignIn,
			AllowedIDPIDs: []uuid.UUID{ssoID, newSSO}, DefaultIDPID: &ssoID,
		})
		require.NoError(t, err)
	})
}

func TestApplicationService_PatchGroup_UnknownSection(t *testing.T) {
	f := newAppServiceFixture(t)
	group := storedGroup(uuid.New())
	f.stubGroup(group)

	err := f.svc.PatchGroup(context.Background(), port.PatchGroupCommand{Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: group.ID, Section: "bogus"})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
}

func storedProfile() model.ApplicationProfile {
	return model.ApplicationProfile{
		ID:                      uuid.New(),
		ProfileName:             "web",
		IsEnabled:               true,
		TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
		GrantTypes:              []model.GrantType{model.GrantTypeAuthorizationCode},
		ResponseTypes:           []model.ResponseType{model.ResponseTypeCode},
		AccessTokenLifetime:     15 * time.Minute,
		IDTokenLifetime:         15 * time.Minute,
		RefreshTokenLifetime:    24 * time.Hour,
		SigningAlgorithm:        model.AlgRS256,
	}
}

func (f *appServiceFixture) stubStoredProfile(p model.ApplicationProfile) {
	f.admin.GetApplicationProfileByIDMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
		clone := p
		return &clone, nil
	})
}

func TestApplicationService_PatchProfile_Sections(t *testing.T) {
	tests := []struct {
		name  string
		patch port.PatchProfileCommand
		check func(t *testing.T, before, after model.ApplicationProfile)
	}{
		{
			name: "lifetimes",
			patch: port.PatchProfileCommand{
				Section: port.ProfileSectionLifetimes, AccessTokenLifetime: 5 * time.Minute,
				IDTokenLifetime: 10 * time.Minute, RefreshTokenLifetime: 48 * time.Hour,
			},
			check: func(t *testing.T, before, after model.ApplicationProfile) {
				assert.Equal(t, 5*time.Minute, after.AccessTokenLifetime)
				assert.Equal(t, 48*time.Hour, after.RefreshTokenLifetime)
				assert.Equal(t, before.TokenEndpointAuthMethod, after.TokenEndpointAuthMethod)
				assert.Equal(t, before.ProfileName, after.ProfileName)
			},
		},
		{
			name: "authentication",
			patch: port.PatchProfileCommand{
				Section: port.ProfileSectionAuthentication, TokenEndpointAuthMethod: model.AuthMethodNone,
				SigningAlgorithm: model.AlgES256, GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode},
			},
			check: func(t *testing.T, before, after model.ApplicationProfile) {
				assert.Equal(t, model.AuthMethodNone, after.TokenEndpointAuthMethod)
				assert.Equal(t, model.AlgES256, after.SigningAlgorithm)
				assert.True(t, after.EnforceRTR, "public clients always rotate refresh tokens")
				assert.Equal(t, before.AccessTokenLifetime, after.AccessTokenLifetime)
			},
		},
		{
			name:  "general",
			patch: port.PatchProfileCommand{Section: port.ProfileSectionGeneral, ProfileName: "  renamed ", IsEnabled: false},
			check: func(t *testing.T, before, after model.ApplicationProfile) {
				assert.Equal(t, "renamed", after.ProfileName)
				assert.False(t, after.IsEnabled)
				assert.Equal(t, before.AccessTokenLifetime, after.AccessTokenLifetime)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAppServiceFixture(t)
			before := storedProfile()
			f.stubStoredProfile(before)
			var after model.ApplicationProfile
			f.admin.UpdateApplicationProfileMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, p model.ApplicationProfile) error {
				after = p
				return nil
			})

			tt.patch.TenantID, tt.patch.ID, tt.patch.Actor = f.tenantID, before.ID, actorOf(f.tenantID)
			require.NoError(t, f.svc.PatchProfile(context.Background(), tt.patch))
			tt.check(t, before, after)
		})
	}
}

func TestApplicationService_PatchProfile_Rejections(t *testing.T) {
	newFixture := func(t *testing.T, p model.ApplicationProfile) *appServiceFixture {
		f := newAppServiceFixture(t)
		f.stubStoredProfile(p)
		f.admin.UpdateApplicationProfileMock.Optional().Set(func(ctx context.Context, tenantUUID uuid.UUID, p model.ApplicationProfile) error {
			t.Error("an invalid profile must not be stored")
			return nil
		})
		return f
	}
	fieldsOf := func(t *testing.T, err error) map[string]string {
		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		return verr.Fields
	}

	t.Run("lifetime out of range", func(t *testing.T) {
		before := storedProfile()
		f := newFixture(t, before)
		err := f.svc.PatchProfile(context.Background(), port.PatchProfileCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.ProfileSectionLifetimes,
			AccessTokenLifetime: 30 * time.Second, IDTokenLifetime: 10 * time.Minute, RefreshTokenLifetime: 365 * 24 * time.Hour,
		})
		fields := fieldsOf(t, err)
		assert.Contains(t, fields, "access_token_lifetime")
		assert.Contains(t, fields, "refresh_token_lifetime")
	})

	t.Run("public client with client credentials", func(t *testing.T) {
		before := storedProfile()
		f := newFixture(t, before)
		err := f.svc.PatchProfile(context.Background(), port.PatchProfileCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.ProfileSectionAuthentication,
			TokenEndpointAuthMethod: model.AuthMethodNone, SigningAlgorithm: model.AlgRS256,
			GrantTypes: []model.GrantType{model.GrantTypeClientCredentials},
		})
		assert.Contains(t, fieldsOf(t, err), "grant_types")
	})

	// The algorithms a profile may name are the ones the server signs with, so a profile can never be saved with one that
	// every token request would fail on.
	for _, alg := range model.SupportedSignatureAlgorithms() {
		t.Run("signing algorithm "+string(alg)+" is accepted", func(t *testing.T) {
			before := storedProfile()
			f := newAppServiceFixture(t)
			f.stubStoredProfile(before)
			var saved model.ApplicationProfile
			f.admin.UpdateApplicationProfileMock.Set(func(ctx context.Context, tenantUUID uuid.UUID, p model.ApplicationProfile) error {
				saved = p
				return nil
			})
			f.admin.GetApplicationsByProfileMock.Optional().Return(nil, nil)

			err := f.svc.PatchProfile(context.Background(), port.PatchProfileCommand{
				Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.ProfileSectionAuthentication,
				TokenEndpointAuthMethod: model.AuthMethodClientSecretPost, SigningAlgorithm: alg,
				GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode},
			})

			require.NoError(t, err)
			assert.Equal(t, alg, saved.SigningAlgorithm)
		})
	}

	for _, alg := range []model.SignatureAlgorithm{"HS256", "none", "PS256", ""} {
		t.Run("signing algorithm "+string(alg)+" is refused", func(t *testing.T) {
			before := storedProfile()
			f := newFixture(t, before)
			err := f.svc.PatchProfile(context.Background(), port.PatchProfileCommand{
				Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.ProfileSectionAuthentication,
				TokenEndpointAuthMethod: model.AuthMethodClientSecretPost, SigningAlgorithm: alg,
				GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode},
			})
			assert.Contains(t, fieldsOf(t, err), "signing_algorithm")
		})
	}

	t.Run("blank name", func(t *testing.T) {
		before := storedProfile()
		f := newFixture(t, before)
		err := f.svc.PatchProfile(context.Background(), port.PatchProfileCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.ProfileSectionGeneral, ProfileName: "   ",
		})
		assert.Contains(t, fieldsOf(t, err), "profile_name")
	})

	t.Run("system profile", func(t *testing.T) {
		before := storedProfile()
		before.IsSystem = true
		f := newFixture(t, before)
		err := f.svc.PatchProfile(context.Background(), port.PatchProfileCommand{
			Actor: actorOf(f.tenantID), TenantID: f.tenantID, ID: before.ID, Section: port.ProfileSectionGeneral, ProfileName: "x",
		})
		assert.ErrorIs(t, err, port.ErrSystemManaged)
	})
}
