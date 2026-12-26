package http

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIDPNew_TypePickerThenForm(t *testing.T) {
	f := newPagesFixture(t)
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: 1, Name: "default"}}, nil)

	picker := f.do(http.MethodGet, "/admin/idps/new", nil, htmx()).Body.String()
	assert.Contains(t, picker, "/admin/idps/new?type=oidc")
	assert.NotContains(t, picker, `name="alias"`)

	form := f.do(http.MethodGet, "/admin/idps/new?type=oidc", nil, htmx()).Body.String()
	assert.Contains(t, form, `name="discovery_endpoint"`)
	assert.Contains(t, form, `name="alias"`)

	local := f.do(http.MethodGet, "/admin/idps/new?type=username-password", nil, htmx()).Body.String()
	assert.NotContains(t, local, `name="discovery_endpoint"`)

	bogus := f.do(http.MethodGet, "/admin/idps/new?type=evil", nil, htmx()).Body.String()
	assert.Contains(t, bogus, "/admin/idps/new?type=oidc", "an unknown type falls back to the picker")
}

func TestIDPCreate_RedirectsToTheNewProviderPage(t *testing.T) {
	f := newPagesFixture(t)
	newID := uuid.New()
	f.idps.CreateIdentityProviderMock.Set(func(ctx context.Context, tID uuid.UUID, p model.IdentityProvider) (*model.IdentityProvider, error) {
		assert.Equal(t, "corp", p.Alias)
		assert.Equal(t, idpSecret, p.Config.ClientSecret)
		p.ID = newID
		return &p, nil
	})

	rec := f.do(http.MethodPost, "/admin/idps", url.Values{
		"idp_type": {"oidc"}, "name": {"Corp"}, "alias": {"corp"}, "partition_id": {"1"},
		"discovery_endpoint": {"https://idp.example.com/.well-known/openid-configuration"}, "client_id": {"sprezz"}, "client_secret": {idpSecret},
	}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("HX-Redirect"), "/admin/idps/"+newID.String())
}

func TestIDPCreate_ValidationErrorsKeepInputButNeverTheSecret(t *testing.T) {
	f := newPagesFixture(t)
	verr := port.NewValidationError()
	verr.Add("alias", "this partition already has a provider with that alias")
	f.idps.CreateIdentityProviderMock.Return(nil, verr)
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: 1, Name: "default"}}, nil)

	rec := f.do(http.MethodPost, "/admin/idps", url.Values{
		"idp_type": {"oidc"}, "name": {"Corp"}, "alias": {"corp"}, "partition_id": {"1"}, "client_secret": {idpSecret},
	}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "already has a provider with that alias")
	assert.Contains(t, body, `value="Corp"`)
	assert.NotContains(t, body, idpSecret)
}

// =============================================================================
// Upstream PKCE: a new provider starts with it on, and it can be switched off
// =============================================================================

// A provider the admin adds is sent PKCE by default: an authorization code that comes back through the browser is of no
// use to whoever intercepts it. A provider that does not know PKCE ignores the parameters.
func TestIDPCreate_ANewProviderStartsWithPKCEOn(t *testing.T) {
	f := newPagesFixture(t)
	var got model.IdentityProvider
	f.idps.CreateIdentityProviderMock.Set(func(_ context.Context, _ uuid.UUID, p model.IdentityProvider) (*model.IdentityProvider, error) {
		got = p
		p.ID = uuid.New()
		return &p, nil
	})

	rec := f.do(http.MethodPost, "/admin/idps", url.Values{
		"idp_type": {"oidc"}, "name": {"Corp"}, "alias": {"corp"}, "partition_id": {"1"},
		"discovery_endpoint": {"https://idp.example.com/.well-known/openid-configuration"}, "client_id": {"sprezz"}, "client_secret": {idpSecret},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, got.Config.PkceEnabled, "nothing was said about PKCE, and it is on")
}

// Opting out is the toggle on the provider's page: an unchecked box is not sent, so it saves as off.
func TestIDPSection_ConnectionCanSwitchPKCEOffAndOn(t *testing.T) {
	for _, sent := range []bool{true, false} {
		f := newPagesFixture(t)
		p := testIDP()
		f.stubIDPPage(p, model.IdentityProviderUsage{})
		var got port.PatchIdentityProviderCommand
		f.idps.PatchIdentityProviderMock.Set(func(_ context.Context, cmd port.PatchIdentityProviderCommand) error {
			got = cmd
			return nil
		})
		form := url.Values{"discovery_endpoint": {"https://idp.example.com/.well-known/openid-configuration"}, "authentication_method": {"client_secret_basic"}}
		if sent {
			form.Set("pkce_enabled", "true")
		}

		rec := f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/connection", form, htmx())

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, sent, got.PkceEnabled, "sent=%v", sent)
	}
}
