package http

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testGroup() model.ApplicationGroup {
	ssoID := uuid.New()
	return model.ApplicationGroup{
		ID:            uuid.New(),
		GroupName:     "partners",
		IsEnabled:     true,
		RedirectURI:   "https://a.example.com/cb",
		RedirectURIs:  []string{"https://a.example.com/cb"},
		AllowedScopes: []string{"openid"},
		DefaultScopes: []string{"openid"},
		AllowedIDPIDs: []uuid.UUID{ssoID},
	}
}

func (f *pagesFixture) stubGroupPage(g model.ApplicationGroup, used []model.ApplicationSummary) {
	f.apps.GetGroupMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error) {
		clone := g
		return &clone, nil
	})
	f.apps.ListApplicationsByGroupMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, id uuid.UUID) ([]model.ApplicationSummary, error) {
		return used, nil
	})
	f.idps.GetPartitionsWithProvidersMock.Optional().Set(func(ctx context.Context, tID uuid.UUID) ([]model.PartitionWithProviders, error) {
		return []model.PartitionWithProviders{{PartitionID: 1, PartitionName: "default", Providers: []model.IdentityProvider{
			{ID: g.AllowedIDPIDs[0], IDPType: model.OpenIDConnectIDPType, Alias: "corp-sso", Enabled: true},
		}}}, nil
	})
}

func TestGroupDetail_FullPageAndFragment(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)
	path := "/admin/applications/groups/" + g.ID.String()

	full := f.do(http.MethodGet, path, nil, nil)
	assert.Equal(t, http.StatusOK, full.Code)
	assert.Contains(t, full.Body.String(), "<html", "a direct visit gets the whole document")
	assert.Contains(t, full.Body.String(), `id="section-redirects"`)
	assert.Contains(t, full.Body.String(), `hx-put="`+path+`/redirects"`)

	fragment := f.do(http.MethodGet, path, nil, htmx())
	assert.Equal(t, http.StatusOK, fragment.Code)
	assert.NotContains(t, fragment.Body.String(), "<html", "an htmx navigation only swaps the main area")
	assert.Contains(t, fragment.Body.String(), "partners")
}

func TestGroupDetail_CachingHeaders(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)

	rec := f.do(http.MethodGet, "/admin/applications/groups/"+g.ID.String(), nil, htmx())
	assert.Contains(t, rec.Header().Values("Vary"), "HX-Request", "caches must keep the two representations apart")
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestGroupDetail_UnknownOrMalformedID(t *testing.T) {
	f := newPagesFixture(t)
	f.apps.GetGroupMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error) {
		return nil, port.ErrGroupNotFound
	})

	assert.Equal(t, http.StatusNotFound, f.do(http.MethodGet, "/admin/applications/groups/not-a-uuid", nil, nil).Code)
	assert.Equal(t, http.StatusNotFound, f.do(http.MethodGet, "/admin/applications/groups/"+uuid.NewString(), nil, nil).Code)
}

func TestGroupDetail_SystemGroupIsReadOnly(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	g.IsSystem = true
	g.GroupName = model.LocalAdminUIGroupName
	f.stubGroupPage(g, nil)

	body := f.do(http.MethodGet, "/admin/applications/groups/"+g.ID.String(), nil, nil).Body.String()

	assert.Contains(t, body, "Managed by Sprezz")
	assert.NotContains(t, body, `id="section-redirects"`, "no editable cards for a locked system group")
	assert.NotContains(t, body, "Danger zone")
}

func TestGroupSection_SaveRerendersOnlyThatCard(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)

	var got port.PatchGroupCommand
	f.apps.PatchGroupMock.Set(func(ctx context.Context, cmd port.PatchGroupCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, "/admin/applications/groups/"+g.ID.String()+"/redirects", url.Values{
		"redirect_uris":        {"https://b.example.com/cb", " https://c.example.com/cb "},
		"default_redirect_uri": {"https://c.example.com/cb"},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, port.GroupSectionRedirects, got.Section)
	assert.Equal(t, []string{"https://b.example.com/cb", "https://c.example.com/cb"}, got.RedirectURIs)
	assert.Equal(t, "https://c.example.com/cb", got.DefaultRedirectURI)
	assert.Equal(t, g.ID, got.ID)
	assert.Equal(t, f.tenantID, got.TenantID)
	assert.Contains(t, rec.Body.String(), `id="section-redirects"`)
	assert.NotContains(t, rec.Body.String(), `id="section-scopes"`, "other cards are untouched")
	assert.Contains(t, rec.Body.String(), "Saved")
}

func TestGroupSection_ValidationErrorKeepsTypedValues(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)

	verr := port.NewValidationError()
	verr.Add("redirect_uris", "http://bad.example.com/cb: plain http is only allowed for localhost")
	f.apps.PatchGroupMock.Return(verr)

	rec := f.do(http.MethodPut, "/admin/applications/groups/"+g.ID.String()+"/redirects", url.Values{
		"redirect_uris": {"http://bad.example.com/cb"},
	}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Equal(t, "true", rec.Header().Get(headerAdminFragment), "the admin script must swap this response in")
	assert.Contains(t, rec.Body.String(), "plain http is only allowed")
	assert.Contains(t, rec.Body.String(), "http://bad.example.com/cb", "the rejected value stays in the form")
}

func TestGroupSection_UnknownSectionAndBadUUIDs(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)

	assert.Equal(t, http.StatusNotFound, f.do(http.MethodPut, "/admin/applications/groups/"+g.ID.String()+"/bogus", url.Values{}, nil).Code)

	f.apps.PatchGroupMock.Optional().Set(func(ctx context.Context, cmd port.PatchGroupCommand) error {
		t.Error("a malformed identifier must be rejected before the use case runs")
		return nil
	})
	rec := f.do(http.MethodPut, "/admin/applications/groups/"+g.ID.String()+"/signin", url.Values{"allowed_idps": {"not-a-uuid"}}, htmx())
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
}

func TestGroupSection_SystemGroupRefusalIsForbidden(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)
	f.apps.PatchGroupMock.Return(port.ErrSystemManaged)

	rec := f.do(http.MethodPut, "/admin/applications/groups/"+g.ID.String()+"/general", url.Values{"group_name": {"x"}}, htmx())

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "managed by the system")
}

// A group is made from a name and the sign-in methods it allows, and the admin continues on its page. What is wrong with the
// form is shown in the form, and nothing is stored.
func TestGroupCreate_MakesTheGroupAndContinuesOnItsPage(t *testing.T) {
	f := newPagesFixture(t)
	sso, def := uuid.New(), uuid.New()
	newID := uuid.New()
	var got port.CreateGroupCommand
	f.apps.CreateGroupMock.Set(func(ctx context.Context, cmd port.CreateGroupCommand) (*model.ApplicationGroup, error) {
		got = cmd
		return &model.ApplicationGroup{ID: newID, GroupName: cmd.GroupName}, nil
	})

	rec := f.do(http.MethodPost, "/admin/applications/groups", url.Values{
		"group_name": {"  Partners "}, "allowed_idps": {sso.String(), " " + def.String() + " "}, "default_idp_id": {def.String()},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "/admin/applications/groups/"+newID.String()+"?msg=Group+created.+Add+redirect+URIs+and+scopes+below.", rec.Header().Get("HX-Redirect"))
	assert.Equal(t, "Partners", got.GroupName, "the name is trimmed")
	assert.Equal(t, f.tenantID, got.TenantID)
	assert.Equal(t, []uuid.UUID{sso, def}, got.AllowedIDPIDs)
	require.NotNil(t, got.DefaultIDPID)
	assert.Equal(t, def, *got.DefaultIDPID)
	assert.Equal(t, []string{"openid", "profile", "email"}, got.AllowedScopes, "a new group starts with the basic scopes")
	assert.Equal(t, []string{"openid"}, got.DefaultScopes)

	t.Run("without a script it is a redirect", func(t *testing.T) {
		rec := f.do(http.MethodPost, "/admin/applications/groups", url.Values{"group_name": {"Plain"}}, nil)
		assert.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "/admin/applications/groups/"+newID.String())
	})
}

func TestGroupCreate_AFormThatIsRefusedShowsWhyAndStoresNothing(t *testing.T) {
	f := newPagesFixture(t)
	f.idps.GetPartitionsWithProvidersMock.Optional().Return([]model.PartitionWithProviders{}, nil)
	f.apps.CreateGroupMock.Optional().Set(func(ctx context.Context, cmd port.CreateGroupCommand) (*model.ApplicationGroup, error) {
		t.Error("a form that does not validate must not reach the service")
		return nil, nil
	})

	t.Run("no name, and values that are not ids", func(t *testing.T) {
		rec := f.do(http.MethodPost, "/admin/applications/groups", url.Values{
			"group_name": {"  "}, "allowed_idps": {"not-an-id"}, "default_idp_id": {"nor-this"},
		}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "a group name is required")
		assert.Contains(t, body, "one or more selected values are invalid")
		assert.Contains(t, body, "the selected value is invalid")
	})

	t.Run("the form cannot be read", func(t *testing.T) {
		rec := f.do(http.MethodPost, "/admin/applications/groups", nil, map[string]string{"Content-Type": "application/x-www-form-urlencoded", "HX-Request": "true"})
		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "an empty form is a form without a name")
	})
}

func TestGroupCreate_TheServicesVerdictIsShownAgainstTheFieldOrAsAnError(t *testing.T) {
	f := newPagesFixture(t)
	f.idps.GetPartitionsWithProvidersMock.Optional().Return([]model.PartitionWithProviders{}, nil)

	t.Run("a field is refused", func(t *testing.T) {
		verr := port.NewValidationError()
		verr.Add("group_name", "this name is already used")
		f.apps.CreateGroupMock.Return(nil, verr)

		rec := f.do(http.MethodPost, "/admin/applications/groups", url.Values{"group_name": {"Taken"}}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), "this name is already used")
		assert.Contains(t, rec.Body.String(), "Taken", "what was typed is kept")
	})

	t.Run("a failure that names no field", func(t *testing.T) {
		f.apps.CreateGroupMock.Return(nil, port.ErrAlreadyExists)

		rec := f.do(http.MethodPost, "/admin/applications/groups", url.Values{"group_name": {"Taken"}}, htmx())

		assert.Equal(t, http.StatusConflict, rec.Code)
	})

	t.Run("the providers of the form cannot be listed", func(t *testing.T) {
		broken := newPagesFixture(t)
		broken.idps.GetPartitionsWithProvidersMock.Return(nil, errors.New("store down"))
		rec := broken.do(http.MethodPost, "/admin/applications/groups", url.Values{"group_name": {""}}, htmx())
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
}

// A group is deleted after its name is typed back, and the service decides whether it may be.
func TestGroupDelete_NeedsTheTypedNameAndShowsWhyItWasRefused(t *testing.T) {
	f := newPagesFixture(t)
	g := testGroup()
	f.stubGroupPage(g, nil)
	deleted := 0
	f.apps.DeleteGroupMock.Optional().Set(func(ctx context.Context, cmd port.DeleteGroupCommand) error {
		assert.Equal(t, f.userID.String(), cmd.Actor.ID, "the signed-in administrator is the actor")
		deleted++
		return nil
	})
	path := "/admin/applications/groups/" + g.ID.String()

	t.Run("a wrong name does not reach the service", func(t *testing.T) {
		rec := f.do(http.MethodDelete, path, url.Values{"confirmation": {"wrong"}}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), "Type the group name exactly")
		assert.Equal(t, 0, deleted)
	})

	t.Run("the right name deletes it and goes back to the list", func(t *testing.T) {
		rec := f.do(http.MethodDelete, path, url.Values{"confirmation": {g.GroupName}}, htmx())

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Header().Get("HX-Redirect"), "/admin/applications/groups?msg=")
		assert.Equal(t, 1, deleted)
	})

	t.Run("a group that is in use is refused by the service and the reason is shown", func(t *testing.T) {
		f.apps.DeleteGroupMock.Optional().Set(func(context.Context, port.DeleteGroupCommand) error { return port.ErrInUse })
		rec := f.do(http.MethodDelete, path, url.Values{"confirmation": {g.GroupName}}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), port.ErrInUse.Error())
	})

	t.Run("a body that cannot be read, and an id that is not an id", func(t *testing.T) {
		badID := f.do(http.MethodDelete, "/admin/applications/groups/not-an-id", url.Values{"confirmation": {"x"}}, htmx())
		assert.Equal(t, http.StatusNotFound, badID.Code)
	})

	t.Run("a group that does not exist is not found", func(t *testing.T) {
		missing := newPagesFixture(t)
		missing.apps.GetGroupMock.Return(nil, port.ErrGroupNotFound)
		rec := missing.do(http.MethodDelete, path, url.Values{"confirmation": {"x"}}, htmx())
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}
