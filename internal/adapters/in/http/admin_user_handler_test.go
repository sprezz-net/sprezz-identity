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

const testUserPartition = int64(7)

func testUser(username string) model.UserProfile {
	return model.UserProfile{
		ID: uuid.New(), PartitionID: testUserPartition, PreferredUsername: username, FirstName: "Ann", LastName: "Lee", Name: "Ann Lee",
		Email: username + "@example.com", EmailVerified: true, LifecycleState: model.LifecycleActivated, CreatedAt: time.Now(),
	}
}

func (f *pagesFixture) stubUserPage(u model.UserProfile, detail port.UserDetail) {
	detail.User = u
	f.users.GetUserMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, part int64, id uuid.UUID) (*port.UserDetail, error) {
		if id != u.ID || part != u.PartitionID {
			return nil, port.ErrUserProfileNotFound
		}
		clone := detail
		return &clone, nil
	})
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: testUserPartition, Name: "customers", AliasName: "customers"}}, nil)
}

func userPath(u model.UserProfile) string {
	return "/admin/users/7/" + u.ID.String()
}

func TestUserDetail_RendersCardsWithoutAnyPasswordMaterial(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{HasPassword: true})

	full := f.do(http.MethodGet, userPath(u), nil, nil)
	require.Equal(t, http.StatusOK, full.Code)
	body := full.Body.String()
	assert.Contains(t, body, "<html")
	for _, section := range []string{"profile", "status", "password"} {
		assert.Contains(t, body, `hx-put="`+userPath(u)+`/`+section+`"`)
	}
	assert.Contains(t, body, `id="section-links"`)
	assert.Contains(t, body, `name="new_password"`)
	assert.Regexp(t, `<input[^>]*name="new_password"[^>]*value=""`, body, "the password field is always empty")

	fragment := f.do(http.MethodGet, userPath(u), nil, htmx())
	assert.NotContains(t, fragment.Body.String(), "<html")
}

func TestUserDetail_AddressesUsersByPartitionAndID(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	var gotPartition int64
	var gotID uuid.UUID
	f.storage.GetPartitionsMock.Optional().Return(nil, nil)
	f.users.GetUserMock.Set(func(ctx context.Context, tID uuid.UUID, part int64, id uuid.UUID) (*port.UserDetail, error) {
		gotPartition, gotID = part, id
		return &port.UserDetail{User: u}, nil
	})

	require.Equal(t, http.StatusOK, f.do(http.MethodGet, userPath(u), nil, htmx()).Code)
	assert.Equal(t, testUserPartition, gotPartition, "the partition comes from the path, not from a query string")
	assert.Equal(t, u.ID, gotID, "the user named in the URL is the one loaded")
}

func TestUserDetail_UnknownOrMalformedTarget(t *testing.T) {
	f := newPagesFixture(t)
	f.users.GetUserMock.Optional().Return(nil, port.ErrUserProfileNotFound)

	for _, path := range []string{"/admin/users/7/not-a-uuid", "/admin/users/x/" + uuid.NewString(), "/admin/users/0/" + uuid.NewString(), "/admin/users/7/" + uuid.NewString()} {
		assert.Equal(t, http.StatusNotFound, f.do(http.MethodGet, path, nil, nil).Code, path)
	}
}

func TestUserDetail_LockedAccountOffersUnlock(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	until := time.Now().Add(time.Hour)
	f.stubUserPage(u, port.UserDetail{HasPassword: true, Locked: true, BlockedUntil: &until})

	body := f.do(http.MethodGet, userPath(u), nil, nil).Body.String()
	assert.Contains(t, body, "Unlock now")
	assert.Contains(t, body, `hx-post="`+userPath(u)+`/unlock"`)
}

func TestUserDetail_OwnAccountCannotBeDeletedFromTheUI(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("me")
	u.ID = f.userID // the signed-in administrator
	f.stubUserPage(u, port.UserDetail{})

	body := f.do(http.MethodGet, userPath(u), nil, nil).Body.String()
	assert.Contains(t, body, "You cannot delete the account you are signed in with")
	assert.NotContains(t, body, `hx-delete="`+userPath(u)+`"`)
}

func TestUserDetail_LinksOfferRemovalOnlyWhenSeveralExist(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	sso, local := uuid.New(), uuid.New()
	links := []port.UserLink{
		{Identity: model.UserIdentity{IdentityProviderID: sso, CoupledAt: time.Now()}, ProviderName: "Corp", ProviderType: model.OpenIDConnectIDPType},
		{Identity: model.UserIdentity{IdentityProviderID: local, CoupledAt: time.Now()}, ProviderName: "Local", ProviderType: model.UsernamePasswordIDPType},
	}
	f.stubUserPage(u, port.UserDetail{Links: links})
	body := f.do(http.MethodGet, userPath(u), nil, nil).Body.String()
	assert.Contains(t, body, `hx-delete="`+userPath(u)+`/identities/`+sso.String()+`"`)

	single := newPagesFixture(t)
	single.stubUserPage(u, port.UserDetail{Links: links[:1]})
	assert.NotContains(t, single.do(http.MethodGet, userPath(u), nil, nil).Body.String(), "/identities/")
}

func TestUserList_FiltersAndLinksToRoutedPages(t *testing.T) {
	f := newPagesFixture(t)
	ann, bob, cy := testUser("ann"), testUser("bob"), testUser("cy")
	bob.Blocked = true
	cy.LifecycleState = model.LifecycleRequested
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: testUserPartition, Name: "customers"}}, nil)
	f.users.ListUsersMock.Optional().Return([]model.UserProfile{ann, bob, cy}, nil)

	all := f.do(http.MethodGet, "/admin/users", nil, htmx()).Body.String()
	assert.Contains(t, all, `href="`+userPath(ann)+`"`, "rows link to routed pages, not modals")

	assert.NotContains(t, f.do(http.MethodGet, "/admin/users?status=blocked", nil, htmx()).Body.String(), ">ann<")
	assert.Contains(t, f.do(http.MethodGet, "/admin/users?status=blocked", nil, htmx()).Body.String(), ">bob<")
	assert.Contains(t, f.do(http.MethodGet, "/admin/users?status=pending", nil, htmx()).Body.String(), ">cy<")
	assert.NotContains(t, f.do(http.MethodGet, "/admin/users?q=BOB", nil, htmx()).Body.String(), ">ann<", "search ignores case")
	assert.Contains(t, f.do(http.MethodGet, "/admin/users?q=nomatch", nil, htmx()).Body.String(), "No users found")
}

func TestUserList_PassesThePartitionFilterToTheService(t *testing.T) {
	f := newPagesFixture(t)
	var got int64
	f.storage.GetPartitionsMock.Optional().Return(nil, nil)
	f.users.ListUsersMock.Set(func(ctx context.Context, tID uuid.UUID, part int64) ([]model.UserProfile, error) {
		got = part
		return nil, nil
	})

	f.do(http.MethodGet, "/admin/users?partition_id=7", nil, htmx())
	assert.Equal(t, testUserPartition, got)
}

func TestUserNew_AndCreate(t *testing.T) {
	f := newPagesFixture(t)
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: testUserPartition, Name: "customers"}}, nil)

	form := f.do(http.MethodGet, "/admin/users/new", nil, htmx()).Body.String()
	assert.Contains(t, form, `name="username"`)
	assert.Contains(t, form, `name="password"`)

	created := testUser("dee")
	f.users.CreateUserMock.Set(func(ctx context.Context, cmd port.CreateUserCommand) (*model.UserProfile, error) {
		assert.Equal(t, "dee", cmd.Username)
		assert.Equal(t, "s3cret-pass", cmd.Password)
		assert.Equal(t, testUserPartition, cmd.PartitionID)
		return &created, nil
	})
	rec := f.do(http.MethodPost, "/admin/users", url.Values{
		"partition_id": {"7"}, "username": {"dee"}, "email": {"dee@example.com"}, "password": {"s3cret-pass"},
	}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("HX-Redirect"), userPath(created))
}

func TestUserCreate_ErrorsKeepInputButNeverThePassword(t *testing.T) {
	f := newPagesFixture(t)
	verr := port.NewValidationError()
	verr.Add("username", port.ErrUsernameAlreadyExists.Error())
	f.users.CreateUserMock.Return(nil, verr)
	f.storage.GetPartitionsMock.Optional().Return([]model.Partition{{ID: testUserPartition, Name: "customers"}}, nil)

	rec := f.do(http.MethodPost, "/admin/users", url.Values{
		"partition_id": {"7"}, "username": {"dee"}, "email": {"dee@example.com"}, "password": {"typed-secret-1"},
	}, htmx())

	require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, port.ErrUsernameAlreadyExists.Error())
	assert.Contains(t, body, `value="dee"`)
	assert.NotContains(t, body, "typed-secret-1")
}

func TestUserSection_ProfileSavesTheNamedUserAndAnswersWithThatCard(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	var got port.PatchUserCommand
	f.users.PatchUserMock.Set(func(ctx context.Context, cmd port.PatchUserCommand) error {
		got = cmd
		return nil
	})

	rec := f.do(http.MethodPut, userPath(u)+"/profile", url.Values{
		"username": {"ann2"}, "first_name": {"Ann"}, "last_name": {"Lee"}, "email": {"ann2@example.com"},
	}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, u.ID, got.ID, "the save names the user from the URL")
	assert.Equal(t, testUserPartition, got.PartitionID)
	assert.Equal(t, f.userID.String(), got.Actor.ID, "the signed-in administrator is the actor, and the guards use it")
	assert.Equal(t, f.tenantID, got.Actor.TenantID)
	assert.Equal(t, port.UserSectionProfile, got.Section)
	assert.Equal(t, "ann2", got.Username)
	body := rec.Body.String()
	assert.Contains(t, body, `id="section-profile"`)
	assert.NotContains(t, body, `id="section-status"`, "only the saved card is returned")
}

func TestUserSection_StatusParsesTheFlags(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	var got port.PatchUserCommand
	f.users.PatchUserMock.Set(func(ctx context.Context, cmd port.PatchUserCommand) error {
		got = cmd
		return nil
	})

	f.do(http.MethodPut, userPath(u)+"/status", url.Values{"lifecycle": {"DEACTIVATED"}, "blocked": {"true"}}, htmx())

	assert.Equal(t, model.LifecycleDeactivated, got.Lifecycle)
	assert.True(t, got.Blocked)
	assert.False(t, got.EmailVerified, "an unchecked box means false")
}

func TestUserSection_PasswordIsNeverReturned(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{HasPassword: true})
	f.users.PatchUserMock.Return(nil)

	rec := f.do(http.MethodPut, userPath(u)+"/password", url.Values{"new_password": {"brand-new-secret"}}, htmx())

	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "brand-new-secret")
}

func TestUserSection_ServiceErrorsAreSanitized(t *testing.T) {
	cases := map[string]struct {
		err    error
		status int
		text   string
	}{
		"own account": {port.ErrOwnAccount, http.StatusConflict, port.ErrOwnAccount.Error()},
		"last admin":  {port.ErrLastAdministrator, http.StatusConflict, port.ErrLastAdministrator.Error()},
		"unexpected":  {errors.New("pq: password authentication failed for user sprezz_db"), http.StatusInternalServerError, "an unexpected error occurred"},
		"validation": {func() error {
			v := port.NewValidationError()
			v.Add("lifecycle", "choose a valid account state")
			return v
		}(), http.StatusUnprocessableEntity, "choose a valid account state"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPagesFixture(t)
			u := testUser("ann")
			f.stubUserPage(u, port.UserDetail{})
			f.users.PatchUserMock.Return(tc.err)

			rec := f.do(http.MethodPut, userPath(u)+"/status", url.Values{"lifecycle": {"ACTIVATED"}}, htmx())

			assert.Equal(t, tc.status, rec.Code)
			assert.Contains(t, rec.Body.String(), tc.text)
			assert.NotContains(t, rec.Body.String(), "sprezz_db")
		})
	}
}

func TestUserSection_UnknownSection(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	assert.Equal(t, http.StatusNotFound, f.do(http.MethodPut, userPath(u)+"/bogus", url.Values{}, htmx()).Code)
}

func TestUserDelete_RequiresTheTypedUsernameAndPassesTheActingAdmin(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	var got port.DeleteUserCommand
	f.users.DeleteUserMock.Set(func(ctx context.Context, cmd port.DeleteUserCommand) error {
		got = cmd
		v := port.NewValidationError()
		v.Add("confirmation", "type the username exactly to confirm deletion")
		return v
	})

	rec := f.do(http.MethodDelete, userPath(u), url.Values{"confirmation": {"wrong"}}, htmx())

	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	assert.Contains(t, rec.Body.String(), "type the username exactly")
	assert.Equal(t, "wrong", got.Confirmation, "the typed text reaches the service, which decides")
	assert.Equal(t, f.userID.String(), got.Actor.ID)
	assert.Equal(t, u.ID, got.ID)
}

func TestUserDelete_ConfirmedDeletionRedirectsToTheList(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	f.users.DeleteUserMock.Return(nil)

	rec := f.do(http.MethodDelete, userPath(u), url.Values{"confirmation": {"ann"}}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("HX-Redirect"), "/admin/users?msg=")
}

func TestUserDelete_GuardErrorsAreShownInTheDangerZone(t *testing.T) {
	for _, guard := range []error{port.ErrOwnAccount, port.ErrLastAdministrator} {
		f := newPagesFixture(t)
		u := testUser("ann")
		f.stubUserPage(u, port.UserDetail{})
		f.users.DeleteUserMock.Return(guard)

		rec := f.do(http.MethodDelete, userPath(u), url.Values{"confirmation": {"ann"}}, htmx())

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Contains(t, rec.Body.String(), guard.Error())
	}
}

func TestUserUnlock_ReloadsThePage(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	var unlock port.UnlockUserCommand
	f.users.UnlockUserMock.Set(func(_ context.Context, cmd port.UnlockUserCommand) error {
		unlock = cmd
		return nil
	})

	rec := f.do(http.MethodPost, userPath(u)+"/unlock", url.Values{}, htmx())

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Account unlocked")
	assert.Equal(t, f.userID.String(), unlock.Actor.ID, "the administrator who unlocks is the actor")
	assert.Equal(t, u.ID, unlock.ID)
}

func TestUserUnlink_AnswersWithTheRefreshedListOrTheRefusal(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	idp := uuid.New()
	f.stubUserPage(u, port.UserDetail{})
	f.users.UnlinkIdentityMock.Return(port.ErrLastSignInMethod)

	rec := f.do(http.MethodDelete, userPath(u)+"/identities/"+idp.String(), nil, htmx())

	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), port.ErrLastSignInMethod.Error())
	assert.Contains(t, rec.Body.String(), `id="section-links"`)
}

func TestUserUnlink_MalformedProvider(t *testing.T) {
	f := newPagesFixture(t)
	u := testUser("ann")
	f.stubUserPage(u, port.UserDetail{})
	assert.Equal(t, http.StatusNotFound, f.do(http.MethodDelete, userPath(u)+"/identities/not-a-uuid", nil, htmx()).Code)
}
