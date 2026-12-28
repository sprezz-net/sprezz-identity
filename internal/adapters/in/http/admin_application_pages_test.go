package http

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
