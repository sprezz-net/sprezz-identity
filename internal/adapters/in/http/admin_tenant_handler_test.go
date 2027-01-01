package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testTenant(name, domain string) model.Tenant {
	return model.Tenant{
		ID: uuid.New(), Name: name, Domain: domain, Scheme: "https",
		Config: model.TenantConfig{
			PredefinedScopes: []string{"openid", "profile"}, RedirectWhitelist: []string{"https://" + domain + "/cb"},
			DefaultRedirectURI: "https://" + domain + "/cb", PredefinedAudiences: []string{"https://api." + domain},
		},
		IsActive: true,
	}
}

func tenantPath(t model.Tenant) string {
	return "/admin/tenants/" + t.ID.String()
}

func (f *pagesFixture) stubTenantPage(t model.Tenant, usage model.TenantUsage) {
	f.tenants.GetTenantMock.Optional().Set(func(ctx context.Context, acting, id uuid.UUID) (*port.TenantDetail, error) {
		if id != t.ID {
			return nil, port.ErrForbidden
		}
		return &port.TenantDetail{Tenant: t, Usage: usage}, nil
	})
}

func TestTenantList_SystemSessionSeesUsageAndMayAdd(t *testing.T) {
	f := newPagesFixture(t)
	acme, globex := testTenant("Acme", "acme.example.com"), testTenant("Globex", "globex.example.com")
	acme.Config.AllowSignup = true
	f.tenants.ListTenantsMock.Return([]port.TenantDetail{
		{Tenant: acme, Usage: model.TenantUsage{Users: 41, Applications: 3}}, {Tenant: globex},
	}, nil)

	body := f.do(http.MethodGet, "/admin/tenants", nil, htmx()).Body.String()
	assert.Contains(t, body, `href="`+tenantPath(acme)+`"`, "rows link to routed pages, not modals")
	assert.Contains(t, body, ">41<")
	assert.Contains(t, body, "+ Add tenant")
	assert.Contains(t, body, "Open", "open registration is flagged")

	assert.NotContains(t, f.do(http.MethodGet, "/admin/tenants?q=GLOBEX", nil, htmx()).Body.String(), ">Acme<", "search ignores case")
	assert.Contains(t, f.do(http.MethodGet, "/admin/tenants?q=nomatch", nil, htmx()).Body.String(), "No tenants found")
}

func TestTenantList_CustomerSessionHasNoAddButton(t *testing.T) {
	f := newPagesFixture(t)
	f.tenant.IsSystem = false
	own := *f.tenant
	f.tenants.ListTenantsMock.Return([]port.TenantDetail{{Tenant: own}}, nil)

	body := f.do(http.MethodGet, "/admin/tenants", nil, htmx()).Body.String()
	assert.NotContains(t, body, "+ Add tenant")
}

func TestTenantDetail_RendersCardsAndTheContents(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{Users: 12, Applications: 4, Providers: 2, Partitions: 1})

	full := f.do(http.MethodGet, tenantPath(acme), nil, nil)
	require.Equal(t, http.StatusOK, full.Code)
	body := full.Body.String()
	assert.Contains(t, body, "<html")
	for _, section := range []string{"general", "signup", "redirects", "scopes"} {
		assert.Contains(t, body, `hx-put="`+tenantPath(acme)+`/`+section+`"`)
	}
	assert.Contains(t, body, `id="section-contents"`)
	assert.NotContains(t, f.do(http.MethodGet, tenantPath(acme), nil, htmx()).Body.String(), "<html")
}

func TestTenantDetail_DangerZoneSaysWhatWouldBeRemoved(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{Users: 12, Applications: 4, Groups: 3, Profiles: 2, Providers: 2, Partitions: 1})

	body := f.do(http.MethodGet, tenantPath(acme), nil, nil).Body.String()
	assert.Contains(t, body, "12 user(s)")
	assert.Contains(t, body, "4 application(s)")
	assert.Contains(t, body, "Its audit trail is kept", "the trail outlives the tenant (blueprint 8.12.4), and the dialog must not say it is deleted")
	assert.NotContains(t, body, "together with its keys, sessions and audit trail")
	assert.Contains(t, body, `hx-delete="`+tenantPath(acme)+`"`)
}

func TestTenantDetail_NoDeletionForSystemOrOwnTenantOrCustomerSessions(t *testing.T) {
	t.Run("the administrative tenant", func(t *testing.T) {
		f := newPagesFixture(t)
		system := testTenant("Platform", "admin.example.com")
		system.IsSystem = true
		f.stubTenantPage(system, model.TenantUsage{})
		body := f.do(http.MethodGet, tenantPath(system), nil, nil).Body.String()
		assert.NotContains(t, body, "Danger zone")
		assert.Contains(t, body, "domain of the administrative tenant is fixed")
	})
	t.Run("the tenant you are signed in to", func(t *testing.T) {
		f := newPagesFixture(t)
		f.tenant.IsSystem = true
		own := *f.tenant
		own.IsSystem = false
		f.tenant.ID = own.ID
		f.stubTenantPage(own, model.TenantUsage{})
		body := f.do(http.MethodGet, tenantPath(own), nil, nil).Body.String()
		assert.Contains(t, body, "cannot be deleted from here")
		assert.NotContains(t, body, `hx-delete=`)
	})
	t.Run("a customer session", func(t *testing.T) {
		f := newPagesFixture(t)
		f.tenant.IsSystem = false
		own := *f.tenant
		f.stubTenantPage(own, model.TenantUsage{})
		assert.NotContains(t, f.do(http.MethodGet, tenantPath(own), nil, nil).Body.String(), "Danger zone")
	})
}

func TestTenantDetail_ForeignOrMalformedID(t *testing.T) {
	f := newPagesFixture(t)
	f.tenants.GetTenantMock.Optional().Return(nil, port.ErrForbidden)

	assert.Equal(t, http.StatusNotFound, f.do(http.MethodGet, "/admin/tenants/not-a-uuid", nil, nil).Code)
	assert.Equal(t, http.StatusForbidden, f.do(http.MethodGet, "/admin/tenants/"+uuid.NewString(), nil, nil).Code)
}

func TestTenantNew_OnlyForTheSystemTenant(t *testing.T) {
	f := newPagesFixture(t)
	assert.Contains(t, f.do(http.MethodGet, "/admin/tenants/new", nil, htmx()).Body.String(), `name="domain"`)

	customer := newPagesFixture(t)
	customer.tenant.IsSystem = false
	assert.Equal(t, http.StatusForbidden, customer.do(http.MethodGet, "/admin/tenants/new", nil, htmx()).Code)
}

func (f *pagesFixture) capturePatch() *port.PatchTenantCommand {
	got := &port.PatchTenantCommand{}
	f.tenants.PatchTenantMock.Set(func(ctx context.Context, cmd port.PatchTenantCommand) error {
		*got = cmd
		return nil
	})
	return got
}

func TestTenantSection_GeneralPassesTheTargetAndTheActor(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{})
	got := f.capturePatch()

	rec := f.do(http.MethodPut, tenantPath(acme)+"/general", url.Values{"name": {"Acme Corp"}, "domain": {"acme.example.com"}}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, acme.ID, got.TenantID, "the tenant named in the URL is the one edited")
	assert.Equal(t, f.tenantID, got.Actor.TenantID, "the signed-in tenant is passed so the service can decide")
	assert.Equal(t, f.userID.String(), got.Actor.ID, "and so is the administrator, who is named in the event")
	assert.Equal(t, model.AuditActorUser, got.Actor.Kind)
	assert.NoError(t, got.Actor.Validate())
	assert.Equal(t, port.TenantSectionGeneral, got.Section)
	body := rec.Body.String()
	assert.Contains(t, body, `id="section-general"`)
	assert.NotContains(t, body, `id="section-scopes"`, "only the saved card is returned")
}

func TestTenantSection_ParsesEachSection(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{})
	got := f.capturePatch()

	f.do(http.MethodPut, tenantPath(acme)+"/redirects", url.Values{
		"redirect_uris": {" https://a.example.com/cb ", "", "https://b.example.com/cb"}, "default_redirect_uri": {"https://b.example.com/cb"},
	}, htmx())
	assert.Equal(t, []string{"https://a.example.com/cb", "https://b.example.com/cb"}, got.RedirectWhitelist)
	assert.Equal(t, "https://b.example.com/cb", got.DefaultRedirectURI)

	f.do(http.MethodPut, tenantPath(acme)+"/scopes", url.Values{
		"predefined_scopes_text": {"openid  email\tread:orders"}, "predefined_audiences": {"https://api.example.com", " "},
	}, htmx())
	assert.Equal(t, []string{"openid", "email", "read:orders"}, got.PredefinedScopes)
	assert.Equal(t, []string{"https://api.example.com"}, got.PredefinedAudiences)

	f.do(http.MethodPut, tenantPath(acme)+"/signup", url.Values{"allow_signup": {"true"}}, htmx())
	assert.True(t, got.AllowSignup)
	f.do(http.MethodPut, tenantPath(acme)+"/signup", url.Values{}, htmx())
	assert.False(t, got.AllowSignup, "an unchecked box means closed registration")
}

func TestTenantSection_ErrorsAreSanitized(t *testing.T) {
	verr := port.NewValidationError()
	verr.Add("domain", "another tenant already uses this domain")
	cases := map[string]struct {
		err    error
		status int
		text   string
	}{
		"validation": {verr, http.StatusUnprocessableEntity, "another tenant already uses this domain"},
		"forbidden":  {port.ErrForbidden, http.StatusForbidden, port.ErrForbidden.Error()},
		"system":     {port.ErrSystemManaged, http.StatusForbidden, port.ErrSystemManaged.Error()},
		"unexpected": {errors.New("pq: password authentication failed for user sprezz_db"), http.StatusInternalServerError, "an unexpected error occurred"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPagesFixture(t)
			acme := testTenant("Acme", "acme.example.com")
			f.stubTenantPage(acme, model.TenantUsage{})
			f.tenants.PatchTenantMock.Return(tc.err)

			rec := f.do(http.MethodPut, tenantPath(acme)+"/general", url.Values{"name": {"A"}, "domain": {"x"}}, htmx())

			assert.Equal(t, tc.status, rec.Code)
			assert.Contains(t, rec.Body.String(), tc.text)
			assert.NotContains(t, rec.Body.String(), "sprezz_db")
		})
	}
}

func TestTenantSection_UnknownSectionAndMalformedID(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{})

	assert.Equal(t, http.StatusNotFound, f.do(http.MethodPut, tenantPath(acme)+"/bogus", url.Values{}, htmx()).Code)
	assert.Equal(t, http.StatusNotFound, f.do(http.MethodPut, "/admin/tenants/not-a-uuid/general", url.Values{}, htmx()).Code)
}

// The whole-form settings save and the toggle endpoint are gone. The paths still match other routes (a section
// of the tenant, the tenant itself), so the router answers "method not allowed" or "not found" instead of running
// the old handlers. What matters is that neither request is ever served successfully.
func TestTenantRoutes_OldEndpointsAreGone(t *testing.T) {
	f := newPagesFixture(t)
	f.tenants.PatchTenantMock.Optional().Set(func(ctx context.Context, cmd port.PatchTenantCommand) error {
		t.Error("the removed endpoints must not reach the service")
		return nil
	})

	for _, rec := range []*httptest.ResponseRecorder{
		f.do(http.MethodPost, "/admin/tenants/settings", url.Values{"name": {"x"}}, htmx()),
		f.do(http.MethodPatch, "/admin/tenants/"+f.tenantID.String()+"/toggle-signup", nil, htmx()),
	} {
		assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, rec.Code)
	}
}

func TestTenantDetail_StatusCardIsOfferedOnlyForOtherTenantsToTheAdministrativeSession(t *testing.T) {
	t.Run("another tenant, administrative session", func(t *testing.T) {
		f := newPagesFixture(t)
		acme := testTenant("Acme", "acme.example.com")
		f.stubTenantPage(acme, model.TenantUsage{})
		body := f.do(http.MethodGet, tenantPath(acme), nil, nil).Body.String()
		assert.Contains(t, body, `hx-put="`+tenantPath(acme)+`/status"`)
		assert.Contains(t, body, `href="#section-status"`)
	})
	t.Run("the administrative tenant itself", func(t *testing.T) {
		f := newPagesFixture(t)
		system := testTenant("Platform", "admin.example.com")
		system.IsSystem = true
		f.stubTenantPage(system, model.TenantUsage{})
		assert.NotContains(t, f.do(http.MethodGet, tenantPath(system), nil, nil).Body.String(), `id="section-status"`)
	})
	t.Run("the tenant you are signed in to", func(t *testing.T) {
		f := newPagesFixture(t)
		own := *f.tenant
		own.IsSystem = false
		f.tenant.IsSystem = true
		f.stubTenantPage(own, model.TenantUsage{})
		assert.NotContains(t, f.do(http.MethodGet, tenantPath(own), nil, nil).Body.String(), `id="section-status"`, "switching yourself off would shut out the console")
	})
	t.Run("a customer session", func(t *testing.T) {
		f := newPagesFixture(t)
		f.tenant.IsSystem = false
		own := *f.tenant
		f.stubTenantPage(own, model.TenantUsage{})
		assert.NotContains(t, f.do(http.MethodGet, tenantPath(own), nil, nil).Body.String(), `id="section-status"`)
	})
}

func TestTenantDetail_AnInactiveTenantIsFlagged(t *testing.T) {
	f := newPagesFixture(t)
	off := testTenant("Off Co", "off.example.com")
	off.IsActive = false
	f.stubTenantPage(off, model.TenantUsage{})

	body := f.do(http.MethodGet, tenantPath(off), nil, nil).Body.String()
	assert.Contains(t, body, "This tenant is not active")
	assert.Contains(t, body, "Not active")
}

func TestTenantSection_StatusParsesTheCheckbox(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{})
	got := f.capturePatch()

	rec := f.do(http.MethodPut, tenantPath(acme)+"/status", url.Values{}, htmx())
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, port.TenantSectionStatus, got.Section)
	assert.False(t, got.Active, "an unchecked box deactivates")
	assert.Contains(t, rec.Body.String(), `id="section-status"`)

	f.do(http.MethodPut, tenantPath(acme)+"/status", url.Values{"active": {"true"}}, htmx())
	assert.True(t, got.Active)
}

func TestTenantSection_StatusRefusalsAreShownInTheCard(t *testing.T) {
	for _, refusal := range []error{port.ErrForbidden, port.ErrSystemManaged, port.ErrOwnAccount} {
		f := newPagesFixture(t)
		acme := testTenant("Acme", "acme.example.com")
		f.stubTenantPage(acme, model.TenantUsage{})
		f.tenants.PatchTenantMock.Return(refusal)

		rec := f.do(http.MethodPut, tenantPath(acme)+"/status", url.Values{}, htmx())

		assert.GreaterOrEqual(t, rec.Code, 400)
		assert.Contains(t, rec.Body.String(), refusal.Error())
	}
}

func TestTenantList_ShowsAndFiltersByStatus(t *testing.T) {
	f := newPagesFixture(t)
	on, off := testTenant("OnCo", "on.example.com"), testTenant("OffCo", "off.example.com")
	on.IsActive, off.IsActive = true, false
	f.tenants.ListTenantsMock.Return([]port.TenantDetail{{Tenant: on}, {Tenant: off}}, nil)

	all := f.do(http.MethodGet, "/admin/tenants", nil, htmx()).Body.String()
	assert.Contains(t, all, "Not active")

	inactive := f.do(http.MethodGet, "/admin/tenants?status=inactive", nil, htmx()).Body.String()
	assert.Contains(t, inactive, ">OffCo<")
	assert.NotContains(t, inactive, ">OnCo<")

	active := f.do(http.MethodGet, "/admin/tenants?status=active", nil, htmx()).Body.String()
	assert.Contains(t, active, ">OnCo<")
	assert.NotContains(t, active, ">OffCo<")
}

func TestAdminErrors_InactiveTenantIsForbidden(t *testing.T) {
	status, message := adminErrorStatus(port.ErrTenantInactive)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, port.ErrTenantInactive.Error(), message)
}

func TestTenantDelete_PassesTheTypedDomainAndTheActingSession(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{})
	var got port.DeleteTenantCommand
	f.tenants.DeleteTenantMock.Set(func(ctx context.Context, cmd port.DeleteTenantCommand) error {
		got = cmd
		v := port.NewValidationError()
		v.Add("confirmation", "type the tenant's domain name exactly to confirm deletion")
		return v
	})

	rec := f.do(http.MethodDelete, tenantPath(acme), url.Values{"confirmation": {"wrong"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "type the tenant")
	assert.Equal(t, "wrong", got.Confirmation, "the typed text reaches the service, which decides")
	assert.Equal(t, acme.ID, got.TenantID)
	assert.Equal(t, f.tenantID, got.Actor.TenantID)
	assert.Equal(t, f.userID.String(), got.Actor.ID, "the administrator is named in the event that says the tenant is gone")
}

func TestTenantDelete_ConfirmedDeletionRedirectsToTheList(t *testing.T) {
	f := newPagesFixture(t)
	acme := testTenant("Acme", "acme.example.com")
	f.stubTenantPage(acme, model.TenantUsage{})
	f.tenants.DeleteTenantMock.Return(nil)

	rec := f.do(http.MethodDelete, tenantPath(acme), url.Values{"confirmation": {"acme.example.com"}}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("HX-Redirect"), "/admin/tenants?msg=")
}

func TestTenantDelete_RefusalsAreShownInTheDangerZone(t *testing.T) {
	for _, refusal := range []error{port.ErrSystemManaged, port.ErrForbidden} {
		f := newPagesFixture(t)
		acme := testTenant("Acme", "acme.example.com")
		f.stubTenantPage(acme, model.TenantUsage{})
		f.tenants.DeleteTenantMock.Return(refusal)

		rec := f.do(http.MethodDelete, tenantPath(acme), url.Values{"confirmation": {"acme.example.com"}}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), refusal.Error())
	}
}

func TestTenantCreate_RedirectsToTheNewTenantPage(t *testing.T) {
	f := newPagesFixture(t)
	created := testTenant("New Co", "new.example.com")
	f.tenants.CreateTenantMock.Set(func(ctx context.Context, cmd port.CreateTenantFromConsoleCommand) (*model.Tenant, error) {
		assert.Equal(t, f.tenantID, cmd.Actor.TenantID)
		assert.Equal(t, f.userID.String(), cmd.Actor.ID)
		assert.Equal(t, "New Co", cmd.Name)
		return &created, nil
	})

	rec := f.do(http.MethodPost, "/admin/tenants", url.Values{"name": {"New Co"}, "domain": {"new.example.com"}}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("HX-Redirect"), tenantPath(created))
}

func TestTenantCreate_ErrorsKeepTheInput(t *testing.T) {
	f := newPagesFixture(t)
	verr := port.NewValidationError()
	verr.Add("domain", "another tenant already uses this domain")
	f.tenants.CreateTenantMock.Return(nil, verr)

	rec := f.do(http.MethodPost, "/admin/tenants", url.Values{"name": {"New Co"}, "domain": {"acme.example.com"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "another tenant already uses this domain")
	assert.Contains(t, body, `value="New Co"`)
}
