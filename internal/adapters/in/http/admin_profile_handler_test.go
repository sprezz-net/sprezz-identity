package http

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testProfile() model.ApplicationProfile {
	return model.ApplicationProfile{
		ID:                      uuid.New(),
		ProfileName:             "web",
		IsEnabled:               true,
		TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
		SigningAlgorithm:        model.AlgRS256,
		GrantTypes:              []model.GrantType{model.GrantTypeAuthorizationCode},
		AccessTokenLifetime:     15 * time.Minute,
		IDTokenLifetime:         15 * time.Minute,
		RefreshTokenLifetime:    24 * time.Hour,
	}
}

func (f *pagesFixture) stubProfilePage(p model.ApplicationProfile, used []model.ApplicationSummary) {
	f.apps.GetProfileMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
		clone := p
		return &clone, nil
	})
	f.apps.ListApplicationsByProfileMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, id uuid.UUID) ([]model.ApplicationSummary, error) {
		return used, nil
	})
}

func TestProfileDetail_ShowsCardsAndUsage(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, []model.ApplicationSummary{{ClientID: "shop", ApplicationName: "Shop"}})

	body := f.do(http.MethodGet, "/admin/applications/profiles/"+p.ID.String(), nil, nil).Body.String()

	for _, section := range []string{"section-general", "section-authentication", "section-lifetimes"} {
		assert.Contains(t, body, `id="`+section+`"`)
	}
	assert.Contains(t, body, "Shop")
	assert.Contains(t, body, "used by 1 application(s)", "a profile in use cannot be deleted and says why")
	assert.NotContains(t, body, `hx-delete=`)
}

func TestProfileSection_LifetimesReadSecondsAndSaveOnlyThatSection(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, nil)

	var got port.PatchProfileCommand
	f.apps.PatchProfileMock.Set(func(ctx context.Context, cmd port.PatchProfileCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/applications/profiles/"+p.ID.String()+"/lifetimes", url.Values{
		"access_token_lifetime":  {"300"},
		"id_token_lifetime":      {"600"},
		"refresh_token_lifetime": {"172800"},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, port.ProfileSectionLifetimes, got.Section)
	assert.Equal(t, 5*time.Minute, got.AccessTokenLifetime)
	assert.Equal(t, 10*time.Minute, got.IDTokenLifetime)
	assert.Equal(t, 48*time.Hour, got.RefreshTokenLifetime)
	assert.NotContains(t, rec.Body.String(), `id="section-authentication"`)
}

func TestProfileSection_RejectsNonNumericLifetimesBeforeTheUseCase(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, nil)
	f.apps.PatchProfileMock.Optional().Set(func(ctx context.Context, cmd port.PatchProfileCommand) error {
		t.Error("an unparseable lifetime must not reach the use case")
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/applications/profiles/"+p.ID.String()+"/lifetimes", url.Values{
		"access_token_lifetime":  {"soon"},
		"id_token_lifetime":      {"600"},
		"refresh_token_lifetime": {"-5"},
	}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "enter a positive whole number")
}

func TestProfileSection_AuthenticationForwardsGrantsAndRTR(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, nil)

	var got port.PatchProfileCommand
	f.apps.PatchProfileMock.Set(func(ctx context.Context, cmd port.PatchProfileCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/applications/profiles/"+p.ID.String()+"/authentication", url.Values{
		"token_endpoint_auth_method": {"none"},
		"signing_algorithm":          {"ES256"},
		"grant_types":                {"authorization_code", "refresh_token"},
		"enforce_rtr":                {"true"},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, model.AuthMethodNone, got.TokenEndpointAuthMethod)
	assert.Equal(t, model.AlgES256, got.SigningAlgorithm)
	assert.Equal(t, []model.GrantType{model.GrantTypeAuthorizationCode, model.GrantTypeRefreshToken}, got.GrantTypes)
	assert.True(t, got.EnforceRTR)
}

// =============================================================================
// Profile page: Require PKCE, and the note for a public client that can still skip it
// =============================================================================

func TestProfileSection_AuthenticationForwardsRequirePKCE(t *testing.T) {
	for _, sent := range []string{"true", ""} {
		f := newPagesFixture(t)
		p := testProfile()
		f.stubProfilePage(p, nil)
		var got port.PatchProfileCommand
		f.apps.PatchProfileMock.Set(func(_ context.Context, cmd port.PatchProfileCommand) error {
			got = cmd
			return nil
		})
		form := url.Values{"token_endpoint_auth_method": {"client_secret_post"}, "signing_algorithm": {"RS256"}, "grant_types": {"authorization_code"}}
		if sent != "" {
			form.Set("require_pkce", sent)
		}

		rec := f.do(http.MethodPut, "/admin/applications/profiles/"+p.ID.String()+"/authentication", form, htmx())

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, sent == "true", got.RequirePKCE, "a checked box is sent, an unchecked one is not")
	}
}

func TestProfileCreate_ForwardsRequirePKCE(t *testing.T) {
	f := newPagesFixture(t)
	var got port.CreateProfileCommand
	f.apps.CreateProfileMock.Set(func(_ context.Context, cmd port.CreateProfileCommand) (*model.ApplicationProfile, error) {
		got = cmd
		p := testProfile()
		return &p, nil
	})

	rec := f.do(http.MethodPost, "/admin/applications/profiles", url.Values{
		"profile_name": {"spa"}, "token_endpoint_auth_method": {"client_secret_basic"}, "signing_algorithm": {"RS256"},
		"grant_types": {"authorization_code"}, "require_pkce": {"true"},
	}, htmx())

	require.NotEqual(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	assert.True(t, got.RequirePKCE)
}

// The new-profile form starts with PKCE on: a new profile is safe unless someone turns it off.
func TestProfileNew_StartsWithPKCERequired(t *testing.T) {
	assert.True(t, defaultProfile().RequirePKCE)
}

func TestProfilePage_ShowsTheToggleAndWarnsAboutAPublicClientThatCanSkipPKCE(t *testing.T) {
	tests := []struct {
		name        string
		method      model.TokenEndpointAuthMethod
		require     bool
		wantWarning bool
		wantInitial string
	}{
		{"public and not required: the warning", model.AuthMethodNone, false, true, `data-require-pkce="false"`},
		{"public and required: none", model.AuthMethodNone, true, false, `data-require-pkce="true"`},
		{"confidential and not required: none", model.AuthMethodClientSecretPost, false, false, `data-require-pkce="false"`},
		{"confidential and required: none", model.AuthMethodClientSecretBasic, true, false, `data-require-pkce="true"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newPagesFixture(t)
			p := testProfile()
			p.TokenEndpointAuthMethod, p.RequirePKCE = tc.method, tc.require
			f.stubProfilePage(p, nil)

			rec := f.do(http.MethodGet, "/admin/applications/profiles/"+p.ID.String(), nil, nil)

			require.Equal(t, http.StatusOK, rec.Code)
			body := rec.Body.String()
			assert.Contains(t, body, `name="require_pkce"`, "the toggle is on the page")
			assert.Contains(t, body, tc.wantInitial, "and its starting state reaches the component")
			assert.Equal(t, tc.wantWarning, strings.Contains(body, "can still skip PKCE"))
		})
	}
}

func TestProfileDelete_NeedsTheTypedName(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, nil)
	f.apps.DeleteProfileMock.Optional().Set(func(ctx context.Context, cmd port.DeleteProfileCommand) error {
		t.Error("a wrong confirmation must not delete anything")
		return nil
	})

	rec := f.do(http.MethodDelete, "/admin/applications/profiles/"+p.ID.String(), url.Values{"confirmation": {"nope"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "Type the profile name exactly")
}

func TestProfileDelete_SuccessRedirectsToTheList(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, nil)
	f.apps.DeleteProfileMock.Return(nil)

	rec := f.do(http.MethodDelete, "/admin/applications/profiles/"+p.ID.String(), url.Values{"confirmation": {"web"}}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get(model.HeaderHxRedirect), "/admin/applications/profiles?msg=")
}

func TestProfileDelete_InUseIsReportedInTheDangerZone(t *testing.T) {
	f := newPagesFixture(t)
	p := testProfile()
	f.stubProfilePage(p, nil)
	f.apps.DeleteProfileMock.Return(port.ErrInUse)

	rec := f.do(http.MethodDelete, "/admin/applications/profiles/"+p.ID.String(), url.Values{"confirmation": {"web"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "still in use")
}

func TestProfileCreate_RedirectsToTheNewProfile(t *testing.T) {
	f := newPagesFixture(t)
	created := testProfile()
	f.apps.CreateProfileMock.Set(func(ctx context.Context, cmd port.CreateProfileCommand) (*model.ApplicationProfile, error) {
		assert.Equal(t, 15*time.Minute, cmd.AccessTokenLifetime, "new profiles start with secure defaults")
		assert.Equal(t, "web", cmd.ProfileName)
		return &created, nil
	})

	rec := f.do(http.MethodPost, "/admin/applications/profiles", url.Values{
		"profile_name":               {"web"},
		"token_endpoint_auth_method": {"client_secret_post"},
		"signing_algorithm":          {"RS256"},
		"grant_types":                {"authorization_code"},
	}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get(model.HeaderHxRedirect), "/admin/applications/profiles/"+created.ID.String())
}

func TestProfileCreate_ValidationErrorsKeepTheFormValues(t *testing.T) {
	f := newPagesFixture(t)
	verr := port.NewValidationError()
	verr.Add("profile_name", "a profile name is required")
	f.apps.CreateProfileMock.Return(nil, verr)

	rec := f.do(http.MethodPost, "/admin/applications/profiles", url.Values{
		"profile_name":               {""},
		"token_endpoint_auth_method": {"none"},
		"signing_algorithm":          {"ES256"},
	}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "a profile name is required")
	assert.Contains(t, rec.Body.String(), `value="none" selected`, "the chosen authentication method is kept")
}
