package http

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const idpSecret = "super-secret-value-123"

func testIDP() model.IdentityProvider {
	return model.IdentityProvider{
		ID: uuid.New(), Name: "Corp SSO", Alias: "corp-sso", IDPType: model.OpenIDConnectIDPType, Enabled: true, PartitionID: 1,
		Issuer: "https://idp.example.com",
		Config: model.IdentityProviderConfig{
			DiscoveryEndpoint: "https://idp.example.com/.well-known/openid-configuration",
			ClientID:          "sprezz", ClientSecret: idpSecret, AuthenticationMethod: "client_secret_basic",
			Scopes: []string{"openid", "email"}, AAL: 1, IAL: 1, DomainAliases: []string{"example.com"},
			DiscoveryResult: `{"issuer":"https://idp.example.com","authorization_endpoint":"https://idp.example.com/auth","token_endpoint":"https://idp.example.com/token","code_challenge_methods_supported":["S256"]}`,
		},
	}
}

func (f *pagesFixture) stubIDPPage(p model.IdentityProvider, usage model.IdentityProviderUsage) {
	usage.ProviderID = p.ID
	f.idps.GetIdentityProviderMock.Optional().Set(func(ctx context.Context, tID, id uuid.UUID) (*model.IdentityProvider, error) {
		if id != p.ID {
			return nil, port.ErrIdentityProviderNotFound
		}
		clone := p
		return &clone, nil
	})
	f.idps.GetIdentityProviderUsageMock.Optional().Return(map[uuid.UUID]model.IdentityProviderUsage{p.ID: usage}, nil)
	f.idps.GetIdentityProvidersMock.Optional().Return([]model.IdentityProvider{p}, nil)
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: 1, Name: "default", AliasName: "main"}}, nil)
}

func TestIDPDetail_RendersCardsAndNeverTheSecret(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{LinkedUsers: 4})
	path := "/admin/idps/" + p.ID.String()

	full := f.do(http.MethodGet, path, nil, nil)
	require.Equal(t, http.StatusOK, full.Code)
	body := full.Body.String()
	assert.Contains(t, body, "<html")
	for _, section := range []string{"general", "connection", "credentials", "behavior", "assurance"} {
		assert.Contains(t, body, `hx-put="`+path+`/`+section+`"`)
	}
	assert.NotContains(t, body, idpSecret, "the stored secret is never sent to the browser")
	assert.Contains(t, body, "A secret is stored")
	assert.Contains(t, body, "https://idp.example.com/auth", "the discovery summary is rendered on the server")

	fragment := f.do(http.MethodGet, path, nil, htmx())
	assert.NotContains(t, fragment.Body.String(), "<html")
	assert.NotContains(t, fragment.Body.String(), idpSecret)
}

func TestIDPDetail_LocalProviderShowsPolicyCard(t *testing.T) {
	f := newPagesFixture(t)
	p := model.IdentityProvider{ID: uuid.New(), Name: "Local", Alias: "username-password", IDPType: model.UsernamePasswordIDPType, Enabled: true, PartitionID: 1,
		Config: model.IdentityProviderConfig{UsernameField: "email", MaxFailedVerificationCount: 5, PasswordBlockedTime: 900, AAL: 1, IAL: 1}}
	f.stubIDPPage(p, model.IdentityProviderUsage{})

	body := f.do(http.MethodGet, "/admin/idps/"+p.ID.String(), nil, nil).Body.String()
	assert.Contains(t, body, `id="section-local-policy"`)
	assert.NotContains(t, body, `id="section-connection"`)
}

func TestIDPDetail_SystemProviderIsReadOnlyWithoutDeletion(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	p.IsSystem = true
	f.stubIDPPage(p, model.IdentityProviderUsage{})

	body := f.do(http.MethodGet, "/admin/idps/"+p.ID.String(), nil, nil).Body.String()
	assert.Contains(t, body, "Managed by Sprezz")
	assert.NotContains(t, body, "Danger zone")
	assert.Contains(t, body, "<fieldset disabled", "every card is locked")
}

func TestIDPDetail_UnknownOrMalformedID(t *testing.T) {
	f := newPagesFixture(t)
	f.idps.GetIdentityProviderMock.Optional().Return(nil, port.ErrIdentityProviderNotFound)

	assert.Equal(t, http.StatusNotFound, f.do(http.MethodGet, "/admin/idps/not-a-uuid", nil, nil).Code)
	assert.Equal(t, http.StatusNotFound, f.do(http.MethodGet, "/admin/idps/"+uuid.NewString(), nil, nil).Code)
}

func TestIDPList_ShowsUsageAndFilters(t *testing.T) {
	f := newPagesFixture(t)
	sso := testIDP()
	local := model.IdentityProvider{ID: uuid.New(), Name: "Local", Alias: "username-password", IDPType: model.UsernamePasswordIDPType, Enabled: false, PartitionID: 1}
	last := time.Now()
	f.idps.GetIdentityProvidersMock.Optional().Return([]model.IdentityProvider{sso, local}, nil)
	f.idps.GetIdentityProviderUsageMock.Optional().Return(map[uuid.UUID]model.IdentityProviderUsage{
		sso.ID: {ProviderID: sso.ID, LinkedUsers: 7, GroupNames: []string{"staff"}, LastLoginAt: &last},
	}, nil)
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: 1, Name: "default", AliasName: "main"}}, nil)

	all := f.do(http.MethodGet, "/admin/idps", nil, htmx()).Body.String()
	assert.Contains(t, all, "Corp SSO")
	assert.Contains(t, all, "Local")
	assert.Contains(t, all, `href="/admin/idps/`+sso.ID.String()+`"`, "rows link to routed pages, not modals")

	assert.NotContains(t, f.do(http.MethodGet, "/admin/idps?type=oidc", nil, htmx()).Body.String(), ">Local<")
	assert.NotContains(t, f.do(http.MethodGet, "/admin/idps?status=active", nil, htmx()).Body.String(), ">Local<")
	assert.NotContains(t, f.do(http.MethodGet, "/admin/idps?q=corp", nil, htmx()).Body.String(), ">Local<")
	assert.Contains(t, f.do(http.MethodGet, "/admin/idps?q=nomatch", nil, htmx()).Body.String(), "No identity providers found")
}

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
	f.idps.CreateIdentityProviderMock.Set(func(ctx context.Context, cmd port.CreateIdentityProviderCommand) (*model.IdentityProvider, error) {
		p := cmd.Provider
		assert.Equal(t, f.userID.String(), cmd.Actor.ID, "the signed-in administrator is the actor")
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

// Upstream PKCE: a provider the admin adds is sent PKCE by default: an authorization code that comes back through the browser is of no
// use to whoever intercepts it. A provider that does not know PKCE ignores the parameters.
func TestIDPCreate_ANewProviderStartsWithPKCEOn(t *testing.T) {
	f := newPagesFixture(t)
	var got model.IdentityProvider
	f.idps.CreateIdentityProviderMock.Set(func(_ context.Context, cmd port.CreateIdentityProviderCommand) (*model.IdentityProvider, error) {
		p := cmd.Provider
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

func TestIDPSection_SavesOnlyThePostedSectionAndAnswersWithThatCard(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})
	var got port.PatchIdentityProviderCommand
	f.idps.PatchIdentityProviderMock.Set(func(ctx context.Context, cmd port.PatchIdentityProviderCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/behavior", url.Values{
		"scopes": {"openid  profile email"}, "domain_aliases": {"a.example.com\n\n b.example.com \n"},
		"user_identifier_claim": {"email"}, "auto_provision_user": {"true"},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, port.IDPSectionBehavior, got.Section)
	assert.Equal(t, p.ID, got.ID)
	assert.Equal(t, []string{"openid", "profile", "email"}, got.Scopes)
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, got.DomainAliases)
	assert.True(t, got.AutoProvisionUser)
	assert.False(t, got.AutoVerifyEmail, "an unchecked box means false")
	body := rec.Body.String()
	assert.Contains(t, body, `id="section-behavior"`)
	assert.NotContains(t, body, `id="section-general"`, "only the saved card is returned")
	assert.NotContains(t, body, idpSecret)
}

func TestIDPSection_CredentialsPostsTheSecretButNeverReturnsIt(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})
	var got port.PatchIdentityProviderCommand
	f.idps.PatchIdentityProviderMock.Set(func(ctx context.Context, cmd port.PatchIdentityProviderCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/credentials", url.Values{"client_id": {"sprezz"}, "client_secret": {""}}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, got.ClientSecret, "an empty field means keep the stored secret")
	assert.NotContains(t, rec.Body.String(), idpSecret)
}

func TestIDPSection_AssuranceParsesTheMappings(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})
	var got port.PatchIdentityProviderCommand
	f.idps.PatchIdentityProviderMock.Set(func(ctx context.Context, cmd port.PatchIdentityProviderCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/assurance", url.Values{
		"aal": {"2"}, "ial": {"1"}, "acr_value": {"gold", "silver"},
		"acr_aal:gold": {"3"}, "acr_ial:gold": {"2"}, "acr_aal:silver": {"0"}, "acr_ial:silver": {"0"},
		"amr_to_aal": {"otp=2\nhwk = 3"},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 2, got.AAL)
	assert.Equal(t, map[string]model.AcrTuple{"gold": {AAL: 3, IAL: 2}}, got.AcrToTuple, "unmapped values are omitted")
	assert.Equal(t, map[string]int{"otp": 2, "hwk": 3}, got.AmrToAAL)
}

func TestIDPSection_MalformedInputIsReportedWithoutCallingTheService(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})
	f.idps.PatchIdentityProviderMock.Optional().Set(func(ctx context.Context, cmd port.PatchIdentityProviderCommand) error {
		t.Error("the service must not be called with a malformed form")
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/assurance", url.Values{"aal": {"high"}, "ial": {"1"}, "amr_to_aal": {"otp"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "enter a whole number")
	assert.Contains(t, rec.Body.String(), "name=level")
}

func TestIDPSection_ServiceErrorsAreSanitized(t *testing.T) {
	cases := map[string]struct {
		err    error
		status int
		text   string
	}{
		"validation": {func() error { v := port.NewValidationError(); v.Add("client_id", "a client ID is required"); return v }(), http.StatusUnprocessableEntity, "a client ID is required"},
		"system":     {port.ErrSystemManaged, http.StatusForbidden, port.ErrSystemManaged.Error()},
		"unexpected": {errors.New("pq: password authentication failed for user sprezz_db"), http.StatusInternalServerError, "an unexpected error occurred"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPagesFixture(t)
			p := testIDP()
			f.stubIDPPage(p, model.IdentityProviderUsage{})
			f.idps.PatchIdentityProviderMock.Return(tc.err)

			rec := f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/credentials", url.Values{"client_id": {""}}, htmx())

			assert.Equal(t, tc.status, rec.Code)
			assert.Contains(t, rec.Body.String(), tc.text)
			assert.NotContains(t, rec.Body.String(), "sprezz_db", "internal error text never reaches the browser")
		})
	}
}

func TestIDPSection_UnknownSection(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})

	assert.Equal(t, http.StatusNotFound, f.do(http.MethodPut, "/admin/idps/"+p.ID.String()+"/bogus", url.Values{}, htmx()).Code)
}

func TestIDPDelete_RequiresTheTypedAlias(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{LinkedUsers: 2})
	f.idps.DeleteIdentityProviderMock.Optional().Set(func(ctx context.Context, cmd port.DeleteIdentityProviderCommand) error {
		t.Error("deleting without the typed alias must not reach the service")
		return nil
	})

	rec := f.do(http.MethodDelete, "/admin/idps/"+p.ID.String(), url.Values{"confirmation": {"wrong"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "Type the provider alias exactly")
}

func TestIDPDelete_ConfirmedDeletionRedirectsToTheList(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})
	f.idps.DeleteIdentityProviderMock.Return(nil)

	rec := f.do(http.MethodDelete, "/admin/idps/"+p.ID.String(), url.Values{"confirmation": {p.Alias}}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("HX-Redirect"), "/admin/idps?msg=")
}

func TestIDPDelete_RefusedWhenInUse(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()
	f.stubIDPPage(p, model.IdentityProviderUsage{})
	f.idps.DeleteIdentityProviderMock.Return(port.ErrInUse)

	rec := f.do(http.MethodDelete, "/admin/idps/"+p.ID.String(), url.Values{"confirmation": {p.Alias}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), port.ErrInUse.Error())
}

func TestIDPDetail_DangerZoneWarnsAboutLinkedUsersAndBlocksWhenAllowedByGroups(t *testing.T) {
	f := newPagesFixture(t)
	p := testIDP()

	f.stubIDPPage(p, model.IdentityProviderUsage{LinkedUsers: 9})
	body := f.do(http.MethodGet, "/admin/idps/"+p.ID.String(), nil, nil).Body.String()
	assert.Contains(t, body, "9 user(s) have signed in with it")
	assert.Contains(t, body, `hx-delete="/admin/idps/`+p.ID.String()+`"`)

	blocked := newPagesFixture(t)
	blocked.stubIDPPage(p, model.IdentityProviderUsage{GroupNames: []string{"Staff"}})
	body = blocked.do(http.MethodGet, "/admin/idps/"+p.ID.String(), nil, nil).Body.String()
	assert.Contains(t, body, "allowed by 1 group(s): Staff")
	assert.NotContains(t, body, `hx-delete=`)
}
