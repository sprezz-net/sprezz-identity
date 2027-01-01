package http

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testApplication(groupID, profileID uuid.UUID) model.ApplicationDetailsProps {
	return model.ApplicationDetailsProps{
		Application: &model.Application{
			ID: uuid.New(), ClientID: "shop", ApplicationName: "Shop", IsEnabled: true, GroupID: groupID, ProfileID: profileID,
		},
		ApplicationProfile: &model.ApplicationProfile{ID: profileID, ProfileName: "web", TokenEndpointAuthMethod: model.AuthMethodClientSecretPost},
		ApplicationGroup:   &model.ApplicationGroup{ID: groupID, GroupName: "partners"},
	}
}

func (f *pagesFixture) stubApplicationPage(d model.ApplicationDetailsProps) {
	f.apps.GetApplicationMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, clientID string) (*model.ApplicationDetailsProps, error) {
		clone := d
		app := *d.Application
		clone.Application = &app
		return &clone, nil
	})
	f.apps.GetProfilesMock.Optional().Set(func(ctx context.Context, tID uuid.UUID) ([]model.ApplicationProfile, error) {
		return []model.ApplicationProfile{*d.ApplicationProfile}, nil
	})
	f.apps.GetGroupsMock.Optional().Set(func(ctx context.Context, tID uuid.UUID) ([]model.ApplicationGroup, error) {
		return []model.ApplicationGroup{*d.ApplicationGroup}, nil
	})
}

func TestApplicationRoutes_StaticPathsAreNotSwallowedByTheClientIDRoute(t *testing.T) {
	f := newPagesFixture(t)
	f.stubDashboard(0, nil, nil)
	f.apps.GetGroupsMock.Optional().Return(nil, nil)
	f.apps.GetProfilesMock.Optional().Return(nil, nil)
	f.idps.GetPartitionsWithProvidersMock.Optional().Return(nil, nil)

	for _, path := range []string{"/admin/applications/new", "/admin/applications/groups", "/admin/applications/profiles", "/admin/applications/groups/new", "/admin/applications/profiles/new"} {
		rec := f.do(http.MethodGet, path, nil, htmx())
		assert.Equal(t, http.StatusOK, rec.Code, path)
	}
}

func TestApplicationDetail_ShowsCardsAndLinksToGroupAndProfile(t *testing.T) {
	f := newPagesFixture(t)
	groupID, profileID := uuid.New(), uuid.New()
	f.stubApplicationPage(testApplication(groupID, profileID))

	body := f.do(http.MethodGet, "/admin/applications/shop", nil, nil).Body.String()

	assert.Contains(t, body, `id="section-general"`)
	assert.Contains(t, body, `id="section-policy"`)
	assert.Contains(t, body, `id="section-credentials"`)
	assert.Contains(t, body, "/admin/applications/groups/"+groupID.String())
	assert.Contains(t, body, "/admin/applications/profiles/"+profileID.String())
}

func TestApplicationDetail_SystemApplicationHasNoDestructiveControls(t *testing.T) {
	f := newPagesFixture(t)
	d := testApplication(uuid.New(), uuid.New())
	d.Application.IsSystem = true
	f.stubApplicationPage(d)

	body := f.do(http.MethodGet, "/admin/applications/shop", nil, nil).Body.String()

	assert.Contains(t, body, "Managed by Sprezz")
	assert.NotContains(t, body, "Danger zone")
	assert.NotContains(t, body, "Reset secret")
	assert.Contains(t, body, "<fieldset disabled", "the cards render read-only")
}

func TestApplicationSection_GeneralKeepsTheEnabledFlagExplicit(t *testing.T) {
	f := newPagesFixture(t)
	f.stubApplicationPage(testApplication(uuid.New(), uuid.New()))

	var got port.UpdateApplicationCommand
	f.apps.UpdateApplicationMock.Set(func(ctx context.Context, cmd port.UpdateApplicationCommand) error {
		got = cmd
		return nil
	})

	// An unchecked checkbox is simply absent from the form, which means "disabled".
	rec := f.do(http.MethodPut, "/admin/applications/shop/general", url.Values{"application_name": {"  Renamed "}}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "Renamed", got.ApplicationName)
	require.NotNil(t, got.IsEnabled)
	assert.False(t, *got.IsEnabled)
}

func TestApplicationSection_PolicyRequiresBothChoices(t *testing.T) {
	f := newPagesFixture(t)
	f.stubApplicationPage(testApplication(uuid.New(), uuid.New()))
	f.apps.UpdateApplicationMock.Optional().Set(func(ctx context.Context, cmd port.UpdateApplicationCommand) error {
		t.Error("an unparseable group must not reach the use case")
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/applications/shop/policy", url.Values{"group_id": {"nonsense"}, "profile_id": {uuid.NewString()}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "choose a group")
}

func TestApplicationSection_UnknownSection(t *testing.T) {
	f := newPagesFixture(t)
	assert.Equal(t, http.StatusNotFound, f.do(http.MethodPut, "/admin/applications/shop/credentials", url.Values{}, nil).Code)
}

func createForm(groupID, profileID uuid.UUID) url.Values {
	return url.Values{
		"application_name": {"Shop"},
		"client_id":        {"shop-1"},
		"group_id":         {groupID.String()},
		"profile_id":       {profileID.String()},
	}
}

func TestApplicationCreate_ConfidentialClientShowsTheSecretOnceInsideTheTransaction(t *testing.T) {
	f := newPagesFixture(t)
	groupID, profileID := uuid.New(), uuid.New()
	f.apps.GetProfileMock.Return(&model.ApplicationProfile{ID: profileID, TokenEndpointAuthMethod: model.AuthMethodClientSecretPost}, nil)
	f.apps.CreateApplicationMock.Set(func(ctx context.Context, cmd port.CreateApplicationCommand) (*model.Application, error) {
		require.NotNil(t, cmd.OnDelivery)
		require.NoError(t, cmd.OnDelivery("s3cr3t-value"))
		return &model.Application{ClientID: cmd.ClientID}, nil
	})

	rec := f.do(http.MethodPost, "/admin/applications", createForm(groupID, profileID), htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "s3cr3t-value")
	assert.Contains(t, rec.Body.String(), "shown only once")
	assert.Empty(t, rec.Header().Get(model.HeaderHxRedirect), "the secret page must not be replaced by a redirect")
}

func TestApplicationCreate_PublicClientRedirectsWithoutASecret(t *testing.T) {
	f := newPagesFixture(t)
	groupID, profileID := uuid.New(), uuid.New()
	f.apps.GetProfileMock.Return(&model.ApplicationProfile{ID: profileID, TokenEndpointAuthMethod: model.AuthMethodNone}, nil)
	f.apps.CreateApplicationMock.Set(func(ctx context.Context, cmd port.CreateApplicationCommand) (*model.Application, error) {
		require.NoError(t, cmd.OnDelivery(""))
		return &model.Application{ClientID: cmd.ClientID}, nil
	})

	rec := f.do(http.MethodPost, "/admin/applications", createForm(groupID, profileID), htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get(model.HeaderHxRedirect), "/admin/applications/shop-1")
	assert.NotContains(t, rec.Body.String(), "shown only once")
}

func TestApplicationCreate_ValidatesTheFormBeforeTouchingTheUseCase(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.GetGroupsMock.Optional().Return(nil, nil)
	f.apps.GetProfilesMock.Optional().Return(nil, nil)
	f.apps.CreateApplicationMock.Optional().Set(func(ctx context.Context, cmd port.CreateApplicationCommand) (*model.Application, error) {
		t.Error("an invalid form must not create anything")
		return nil, nil
	})

	rec := f.do(http.MethodPost, "/admin/applications", url.Values{
		"application_name": {""},
		"client_id":        {"has spaces!"},
		"group_id":         {""},
		"profile_id":       {"x"},
	}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "an application name is required")
	assert.Contains(t, body, "use letters, digits and - _ . ~ only")
	assert.Contains(t, body, "choose a group")
	assert.Contains(t, body, "choose a profile")
}

func TestApplicationCreate_DuplicateClientIDIsAFieldError(t *testing.T) {
	f := newPagesFixture(t)
	groupID, profileID := uuid.New(), uuid.New()
	f.apps.GetProfileMock.Return(&model.ApplicationProfile{ID: profileID, TokenEndpointAuthMethod: model.AuthMethodNone}, nil)
	f.apps.GetGroupsMock.Optional().Return(nil, nil)
	f.apps.GetProfilesMock.Optional().Return(nil, nil)
	f.apps.CreateApplicationMock.Return(nil, fmt.Errorf("storage: application client_id already exists: %w", port.ErrApplicationNotFound))

	rec := f.do(http.MethodPost, "/admin/applications", createForm(groupID, profileID), htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "this client ID is already taken")
}

func TestApplicationCreate_UnexpectedFailuresAreSanitized(t *testing.T) {
	f := newPagesFixture(t)
	groupID, profileID := uuid.New(), uuid.New()
	f.apps.GetProfileMock.Return(&model.ApplicationProfile{ID: profileID, TokenEndpointAuthMethod: model.AuthMethodNone}, nil)
	f.apps.CreateApplicationMock.Return(nil, errors.New("pq: password authentication failed for user admin"))

	rec := f.do(http.MethodPost, "/admin/applications", createForm(groupID, profileID), htmx())

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "password authentication")
}

func TestApplicationResetSecret_ShowsTheNewSecretOnce(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.ResetApplicationSecretMock.Set(func(ctx context.Context, cmd port.ResetApplicationSecretCommand) error {
		assert.Equal(t, "shop", cmd.ClientID)
		return cmd.OnDelivery("fresh-secret")
	})

	rec := f.do(http.MethodPost, "/admin/applications/shop/reset-secret", url.Values{}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "fresh-secret")
}

func TestApplicationResetSecret_SystemApplicationIsForbidden(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.ResetApplicationSecretMock.Return(port.ErrSystemManaged)

	rec := f.do(http.MethodPost, "/admin/applications/admin_ui/reset-secret", url.Values{}, htmx())

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func sampleSummaries() []model.ApplicationSummary {
	return []model.ApplicationSummary{
		{ClientID: "shop-web", ApplicationName: "Shop", GroupName: "partners", ProfileName: "web", GroupID: uuid.New(), ProfileID: uuid.New()},
		{ClientID: "dyn_abc", ApplicationName: "Partner Portal", IsDynamic: true, GroupID: uuid.New(), ProfileID: uuid.New()},
		{ClientID: "billing", ApplicationName: "Billing", GroupID: uuid.New(), ProfileID: uuid.New()},
	}
}

func TestFilterApplications(t *testing.T) {
	apps := sampleSummaries()

	tests := []struct {
		name  string
		kind  string
		query string
		want  []string
	}{
		{name: "no filter", want: []string{"shop-web", "dyn_abc", "billing"}},
		{name: "static only", kind: "static", want: []string{"shop-web", "billing"}},
		{name: "dynamic only", kind: "dynamic", want: []string{"dyn_abc"}},
		{name: "search by name ignores case", query: "SHOP", want: []string{"shop-web"}},
		{name: "search by client id", query: "dyn_", want: []string{"dyn_abc"}},
		{name: "search trims whitespace", query: "  bill ", want: []string{"billing"}},
		{name: "filter and search combine", kind: "static", query: "portal", want: []string{}},
		{name: "unknown type shows everything", kind: "other", want: []string{"shop-web", "dyn_abc", "billing"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := []string{}
			for _, app := range filterApplications(apps, tt.kind, tt.query) {
				got = append(got, app.ClientID)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestApplicationsList_FilterAndSearchAreAddressable(t *testing.T) {
	f := newPagesFixture(t)
	f.stubDashboard(0, nil, nil)
	f.apps.GetApplicationDashboardMock.Optional().Set(func(ctx context.Context, tID uuid.UUID) ([]model.ApplicationSummary, []model.ApplicationProfile, []model.ApplicationGroup, error) {
		return sampleSummaries(), make([]model.ApplicationProfile, 2), make([]model.ApplicationGroup, 4), nil
	})

	q := url.Values{"type": {"static"}, "q": {"shop"}}.Encode()
	body := f.do(http.MethodGet, "/admin/applications?"+q, nil, htmx()).Body.String()

	assert.Contains(t, body, "Shop")
	assert.NotContains(t, body, "Partner Portal", "the dynamic application is filtered out")
	assert.NotContains(t, body, "Billing", "the search narrows the list")
	assert.Contains(t, body, `value="shop"`, "the search box keeps its value")
	assert.Contains(t, body, `(3)`, "the tab counts come from the unfiltered totals")
	assert.Contains(t, body, `aria-current="page"`)
}

func TestApplicationsList_EmptyStateAndFlashMessage(t *testing.T) {
	f := newPagesFixture(t)
	f.stubDashboard(0, nil, nil)

	body := f.do(http.MethodGet, "/admin/applications?msg=Application+deleted", nil, nil).Body.String()

	assert.Contains(t, body, "No applications found")
	assert.Contains(t, body, "Application deleted")
	assert.Contains(t, body, `href="/admin/applications/new"`)
}

func TestSubNavigation_EveryTabHasItsOwnAddress(t *testing.T) {
	f := newPagesFixture(t)
	f.stubDashboard(2, make([]model.ApplicationGroup, 3), make([]model.ApplicationProfile, 1))

	body := f.do(http.MethodGet, "/admin/applications", nil, nil).Body.String()

	for _, href := range []string{`href="/admin/applications"`, `href="/admin/applications/groups"`, `href="/admin/applications/profiles"`} {
		assert.Contains(t, body, href)
	}
	assert.Contains(t, body, `hx-push-url="true"`)
}

// An application is deleted after its client ID is typed back, and the service decides whether it may be.
func TestApplicationDelete_NeedsTheTypedClientIDAndShowsWhyItWasRefused(t *testing.T) {
	f := newPagesFixture(t)
	f.stubApplicationPage(testApplication(uuid.New(), uuid.New()))
	deleted := 0
	f.apps.DeleteApplicationMock.Optional().Set(func(ctx context.Context, cmd port.DeleteApplicationCommand) error {
		assert.Equal(t, "shop", cmd.ClientID)
		assert.Equal(t, f.userID.String(), cmd.Actor.ID, "the signed-in administrator is the actor")
		deleted++
		return nil
	})
	path := "/admin/applications/shop"

	t.Run("a wrong client ID does not reach the service", func(t *testing.T) {
		rec := f.do(http.MethodDelete, path, url.Values{"confirmation": {"shop-1"}}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), "Type the client ID exactly")
		assert.Equal(t, 0, deleted)
	})
	t.Run("no confirmation at all is a wrong one", func(t *testing.T) {
		rec := f.do(http.MethodDelete, path, url.Values{}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Equal(t, 0, deleted)
	})
	t.Run("the right client ID deletes it and goes back to the list", func(t *testing.T) {
		rec := f.do(http.MethodDelete, path, url.Values{"confirmation": {"shop"}}, htmx())

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Header().Get("HX-Redirect"), "/admin/applications?msg=Application+deleted")
		assert.Equal(t, 1, deleted)
	})
	t.Run("a refusal of the service is shown, whatever the status says", func(t *testing.T) {
		for err, shown := range map[error]string{
			port.ErrSystemManaged: port.ErrSystemManaged.Error(),
			port.ErrInUse:         port.ErrInUse.Error(),
			errors.New("db down"): "an unexpected error occurred",
		} {
			f.apps.DeleteApplicationMock.Optional().Set(func(context.Context, port.DeleteApplicationCommand) error { return err })

			rec := f.do(http.MethodDelete, path, url.Values{"confirmation": {"shop"}}, htmx())

			assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
			assert.Contains(t, rec.Body.String(), shown)
			assert.NotContains(t, rec.Body.String(), "db down", "an internal error never reaches the browser")
		}
	})
}

func TestApplicationDelete_AnApplicationThatIsNotThereIsNotFound(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.GetApplicationMock.Return(nil, port.ErrApplicationNotFound)
	f.apps.DeleteApplicationMock.Optional().Set(func(context.Context, port.DeleteApplicationCommand) error {
		t.Error("nothing is deleted for an application that does not exist")
		return nil
	})

	rec := f.do(http.MethodDelete, "/admin/applications/ghost", url.Values{"confirmation": {"ghost"}}, htmx())

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestApplicationDelete_ABodyThatCannotBeReadIsABadRequest(t *testing.T) {
	f := newPagesFixture(t)
	req := httptest.NewRequest(http.MethodDelete, "/admin/applications/shop", strings.NewReader("confirmation=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(model.HeaderHxRequest, "true")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Host = testAdminHost
	req.AddCookie(&http.Cookie{Name: testAdminCookieName, Value: testSessionSecret})
	rec := httptest.NewRecorder()

	f.adapter.Router().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// A save that fails shows the failure on the card, and keeps what the administrator typed.
func TestApplicationSection_AFailedSaveKeepsWhatWasTypedAndSaysWhy(t *testing.T) {
	f := newPagesFixture(t)
	groupID, profileID := uuid.New(), uuid.New()
	f.stubApplicationPage(testApplication(groupID, profileID))

	cases := []struct {
		name    string
		path    string
		form    url.Values
		err     error
		status  int
		message string
		kept    string
	}{
		{"general, refused as a system application", "/admin/applications/shop/general",
			url.Values{"application_name": {"Typed Name"}, "is_enabled": {"true"}}, port.ErrSystemManaged, http.StatusForbidden, port.ErrSystemManaged.Error(), "Typed Name"},
		{"general, a name that is taken", "/admin/applications/shop/general",
			url.Values{"application_name": {"Typed Name"}}, port.ErrAlreadyExists, http.StatusConflict, port.ErrAlreadyExists.Error(), "Typed Name"},
		{"policy, a profile that is gone", "/admin/applications/shop/policy",
			url.Values{"group_id": {groupID.String()}, "profile_id": {profileID.String()}}, port.ErrProfileNotFound, http.StatusNotFound, port.ErrProfileNotFound.Error(), ""},
		{"policy, a group that is gone", "/admin/applications/shop/policy",
			url.Values{"group_id": {uuid.NewString()}, "profile_id": {profileID.String()}}, port.ErrGroupNotFound, http.StatusNotFound, port.ErrGroupNotFound.Error(), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.apps.UpdateApplicationMock.Set(func(context.Context, port.UpdateApplicationCommand) error { return tc.err })

			rec := f.do(http.MethodPut, tc.path, tc.form, htmx())

			assert.Equal(t, tc.status, rec.Code)
			assert.Contains(t, rec.Body.String(), tc.message)
			if tc.kept != "" {
				assert.Contains(t, rec.Body.String(), tc.kept, "the card shows what was typed, not the stored name")
			}
		})
	}
}

func TestApplicationSection_AnApplicationThatIsNotThereIsNotFound(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.GetApplicationMock.Return(nil, port.ErrApplicationNotFound)

	rec := f.do(http.MethodPut, "/admin/applications/ghost/general", url.Values{"application_name": {"x"}}, htmx())

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestApplicationDetail_APageThatCannotBeLoadedIsAnError(t *testing.T) {
	down := errors.New("storage is down")
	steps := []struct {
		name    string
		arrange func(f *pagesFixture)
		status  int
	}{
		{"the application", func(f *pagesFixture) { f.apps.GetApplicationMock.Return(nil, port.ErrApplicationNotFound) }, http.StatusNotFound},
		{"the profiles", func(f *pagesFixture) {
			f.apps.GetApplicationMock.Return(&model.ApplicationDetailsProps{Application: &model.Application{ClientID: "shop"}}, nil)
			f.apps.GetProfilesMock.Return(nil, down)
		}, http.StatusInternalServerError},
		{"the groups", func(f *pagesFixture) {
			f.apps.GetApplicationMock.Return(&model.ApplicationDetailsProps{Application: &model.Application{ClientID: "shop"}}, nil)
			f.apps.GetProfilesMock.Return(nil, nil)
			f.apps.GetGroupsMock.Return(nil, down)
		}, http.StatusInternalServerError},
	}
	for _, tc := range steps {
		t.Run(tc.name, func(t *testing.T) {
			f := newPagesFixture(t)
			tc.arrange(f)

			rec := f.do(http.MethodGet, "/admin/applications/shop", nil, nil)

			assert.Equal(t, tc.status, rec.Code)
			assert.NotContains(t, rec.Body.String(), down.Error(), "the cause of a failure is logged, not shown")
		})
	}
}

// A policy that is refused leaves the card showing the choice that was made, not the one that is stored: the
// administrator sees what was refused and can change it, instead of finding the old choice back as if nothing happened.
func TestApplicationSection_ARefusedPolicyStaysSelectedOnTheCard(t *testing.T) {
	f := newPagesFixture(t)
	storedGroup, storedProfile := uuid.New(), uuid.New()
	d := testApplication(storedGroup, storedProfile)
	f.stubApplicationPage(d)
	chosenGroup := uuid.New()
	f.apps.GetGroupsMock.Set(func(context.Context, uuid.UUID) ([]model.ApplicationGroup, error) {
		return []model.ApplicationGroup{*d.ApplicationGroup, {ID: chosenGroup, GroupName: "chosen"}}, nil
	})
	f.apps.UpdateApplicationMock.Return(port.ErrGroupNotFound)

	rec := f.do(http.MethodPut, "/admin/applications/shop/policy",
		url.Values{"group_id": {chosenGroup.String()}, "profile_id": {storedProfile.String()}}, htmx())

	body := rec.Body.String()
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Regexp(t, `<option value="`+chosenGroup.String()+`"[^>]*selected`, body, "the choice that was made is selected")
	assert.NotRegexp(t, `<option value="`+storedGroup.String()+`"[^>]*selected`, body, "and the stored one is not")
}
