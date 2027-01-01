package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantService_CreateTenant(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	svc := NewTenantService(storage, adminStorage, clock, idpService, "unittest", "admin-domain.com")

	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		return &model.Tenant{ID: id, Name: "My Tenant", Domain: "my-tenant.com", IsActive: true}, nil
	})
	// the provisioning runs in one transaction, on the storage the transaction hands out
	storage.InTransactionMock.Set(func(ctx context.Context, fn func(txRepo port.Storage) error) error {
		return fn(struct {
			port.Storage
			port.AdminStorage
		}{Storage: storage, AdminStorage: adminStorage})
	})
	// no administrative tenant yet: there is no console group to create
	storage.ResolveTenantByDomainMock.Expect(minimock.AnyContext, "admin-domain.com").Return(nil, port.ErrTenantNotFound)

	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		return nil
	})

	adminStorage.CreatePartitionMock.Set(func(ctx context.Context, tenantID uuid.UUID, name, aliasName string) (*model.Partition, error) {
		return &model.Partition{ID: 1, TenantID: tenantID, Name: name, AliasName: aliasName}, nil
	})

	adminStorage.CreateIdentityProviderMock.Set(func(ctx context.Context, tenantID uuid.UUID, idp model.IdentityProvider) error {
		if idp.Alias != "admin-sso" {
			t.Errorf("expected provider alias 'admin-sso', got %s", idp.Alias)
		}
		if idp.PartitionID != 1 {
			t.Errorf("expected provider to be bound to partition 1, got %d", idp.PartitionID)
		}
		return nil
	})

	cmd := port.CreateTenantCommand{
		TenantName:  "My Tenant",
		DomainName:  "my-tenant.com",
		AllowSignup: false,
	}
	tenant, err := svc.CreateTenant(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if tenant.Name != "My Tenant" || tenant.Domain != "my-tenant.com" {
		t.Error("unexpected tenant attributes")
	}
}

func TestTenantService_GetTenant(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	svc := NewTenantService(storage, adminStorage, clock, idpService, "unittest", "admin-domain.com")

	id := uuid.New()
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, id).Return(&model.Tenant{ID: id, Name: "Hello", IsActive: true}, nil)

	tenant, err := svc.GetTenant(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if tenant.Name != "Hello" {
		t.Error("unexpected tenant name")
	}
}

func TestTenantService_ToggleSignup(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	svc := NewTenantService(storage, adminStorage, clock, idpService, "unittest", "admin-domain.com")

	id := uuid.New()
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, id).Return(&model.Tenant{
		ID:       id,
		Name:     "Hello",
		Config:   model.TenantConfig{AllowSignup: false},
		IsActive: true,
	}, nil)
	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		if !tenant.Config.AllowSignup {
			t.Error("expected allow signup to be toggled to true")
		}
		return nil
	})

	tenant, err := svc.ToggleSignup(context.Background(), id, true)
	if err != nil {
		t.Fatal(err)
	}
	if !tenant.Config.AllowSignup {
		t.Error("expected toggled allow signup")
	}
}

func TestTenantService_UpdateTenant(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	crypto := portmock.NewCryptoMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)
	idpService := NewIdentityProviderService(storage, adminStorage, crypto, clock, nil)

	svc := NewTenantService(storage, adminStorage, clock, idpService, "unittest", "admin-domain.com")

	id := uuid.New()
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, id).Return(&model.Tenant{ID: id, Name: "Hello", IsActive: true}, nil)
	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		if tenant.Name != "Updated" {
			t.Errorf("expected updated name, got %s", tenant.Name)
		}
		return nil
	})

	tenant, err := svc.UpdateTenant(context.Background(), id, "Updated", "new-domain.com", model.TenantConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if tenant.Name != "Updated" {
		t.Error("unexpected name after update")
	}
}

// Every tenant gets a group of its own in the administrative tenant, holding the exact URIs of its console and nothing
// else. The console registers into it, so the console of one tenant can never use the URIs of another.
func TestCreateTenant_GivesItsConsoleAGroupInTheAdministrativeTenant(t *testing.T) {
	w := newConsoleWorld(t)

	acme := w.createTenant(t, "acme.example.com")

	group, err := w.consoleGroup(t, acme)
	require.NoError(t, err)
	assert.Equal(t, w.admin.ID, group.TenantID, "the group lives in the administrative tenant: it is the identity provider")
	assert.True(t, group.IsSystem, "nobody edits or deletes it from the console")
	assert.Equal(t, []string{"https://acme.example.com/oauth/federation/callback"}, group.RedirectURIs)
	assert.Equal(t, []string{"https://acme.example.com/admin"}, group.PostLogoutRedirectURIs)
	assert.Equal(t, "https://acme.example.com/admin/logout", group.FrontChannelLogoutURI)
}

func TestCreateTenant_TheConsoleGroupCopiesTheSettingsOfTheLocalAdminGroup(t *testing.T) {
	w := newConsoleWorld(t)
	template, err := w.storage.GetGroupByName(context.Background(), w.admin.ID, model.LocalAdminUIGroupName)
	require.NoError(t, err)

	group, err := w.consoleGroup(t, w.createTenant(t, "acme.example.com"))

	require.NoError(t, err)
	assert.Equal(t, template.AllowedScopes, group.AllowedScopes)
	assert.Equal(t, template.DefaultScopes, group.DefaultScopes)
	assert.Equal(t, template.AllowedIDPIDs, group.AllowedIDPIDs, "the same sign-in methods of the administrative tenant")
	assert.Equal(t, template.DefaultIDPID, group.DefaultIDPID)
}

func TestCreateTenant_EachConsoleHasItsOwnGroup(t *testing.T) {
	w := newConsoleWorld(t)

	acme := w.createTenant(t, "acme.example.com")
	globex := w.createTenant(t, "globex.example.com")

	acmeGroup, err := w.consoleGroup(t, acme)
	require.NoError(t, err)
	globexGroup, err := w.consoleGroup(t, globex)
	require.NoError(t, err)
	assert.NotEqual(t, acmeGroup.ID, globexGroup.ID)
	assert.NotContains(t, acmeGroup.RedirectURIs, globexGroup.RedirectURIs[0], "no console can use the callback of another")
	assert.NotContains(t, acmeGroup.PostLogoutRedirectURIs, globexGroup.PostLogoutRedirectURIs[0])
}

func TestBootstrap_TheAdministrativeTenantGetsNoConsoleGroupOfItsOwn(t *testing.T) {
	w := newConsoleWorld(t)

	_, err := w.consoleGroup(t, w.admin)

	assert.ErrorIs(t, err, port.ErrGroupNotFound, "its console uses the groups of the bootstrap")
}

// The ceiling of the administrative tenant: three patterns, so the consoles of other tenants pass it, with the exact
// match against their own group deciding. The list does not grow with every tenant.
func TestCreateTenant_TheAdministrativeWhitelistDoesNotGrowWithEveryTenant(t *testing.T) {
	w := newConsoleWorld(t)
	before := len(w.admin.Config.RedirectWhitelist)

	w.createTenant(t, "acme.example.com")
	w.createTenant(t, "globex.example.com")

	after, err := w.storage.ResolveTenantByUUID(context.Background(), w.admin.ID)
	require.NoError(t, err)
	assert.Len(t, after.Config.RedirectWhitelist, before)
	assert.Contains(t, after.Config.RedirectWhitelist, "https://*/oauth/federation/callback")
	assert.Contains(t, after.Config.RedirectWhitelist, "https://*/admin")
	assert.Contains(t, after.Config.RedirectWhitelist, "https://*/admin/logout")
}

// A tenant that changes its domain moves its console: the group holds URIs derived from the domain.
func TestMoveConsoleGroupURIs_FollowsTheDomainOfTheTenant(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	moved := *acme
	moved.Domain = "acme.example.net"

	require.NoError(t, moveConsoleGroupURIs(context.Background(), w.storage, w.storage, consoleTestAdminHost, moved, w.clock.Now()))

	group, err := w.consoleGroup(t, acme)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://acme.example.net/oauth/federation/callback"}, group.RedirectURIs)
	assert.Equal(t, []string{"https://acme.example.net/admin"}, group.PostLogoutRedirectURIs)
	assert.Equal(t, "https://acme.example.net/admin/logout", group.FrontChannelLogoutURI)
}

func TestMoveConsoleGroupURIs_ATenantWithoutAGroupIsLeftAlone(t *testing.T) {
	w := newConsoleWorld(t)

	err := moveConsoleGroupURIs(context.Background(), w.storage, w.storage, consoleTestAdminHost,
		model.Tenant{ID: uuid.New(), Domain: "new.example.com", Scheme: "https"}, w.clock.Now())

	assert.NoError(t, err)
}

// The tenant service is the one place that knows where the console groups live; the admin tenant service reports a
// changed domain to it through the tenant use case.
func TestTenantService_FollowDomainChangeMovesTheConsoleGroup(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	moved := *acme
	moved.Domain = "acme.example.net"

	require.NoError(t, w.svc.FollowDomainChange(context.Background(), moved))

	group, err := w.consoleGroup(t, acme)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://acme.example.net/admin"}, group.PostLogoutRedirectURIs)
}

// Creating a tenant writes the tenant, its partitions, the link to the administrative sign-in and the group its console
// registers in. It is one step: a failure anywhere leaves nothing behind, so the same request can be made again.
func TestCreateTenant_AFailureAtAnyStepLeavesNothingBehindAndTheRequestCanBeRepeated(t *testing.T) {
	for _, step := range []string{"tenant", "partition", "provider", "group"} {
		t.Run("failing at the "+step, func(t *testing.T) {
			w := newConsoleWorld(t)
			svc, state := w.flakyTenantService(t)
			before := w.footprint(t)
			cmd := port.CreateTenantCommand{TenantName: "Acme", DomainName: "acme.example.com"}

			state.failOn, state.remaining = step, 1
			_, err := svc.CreateTenant(context.Background(), cmd)

			require.ErrorIs(t, err, errInjected)
			_, err = w.storage.ResolveTenantByDomain(context.Background(), cmd.DomainName)
			assert.ErrorIs(t, err, port.ErrTenantNotFound, "the domain is free again")
			assert.Equal(t, before, w.footprint(t), "no tenant, partition, provider or group is left")

			tenant, err := svc.CreateTenant(context.Background(), cmd)

			require.NoError(t, err, "the same request goes through the second time")
			group, err := w.consoleGroup(t, tenant)
			require.NoError(t, err)
			assert.Equal(t, []string{"https://acme.example.com/oauth/federation/callback"}, group.RedirectURIs)
		})
	}
}

// The case behind the change: the group of the console was the last write, and when it failed the tenant stayed, with a
// console that could never register. Now the tenant is created again and its console signs in.
func TestCreateTenant_ATenantCreatedAfterAFailedAttemptCanOpenItsConsole(t *testing.T) {
	w := newConsoleWorld(t)
	svc, state := w.flakyTenantService(t)
	cmd := port.CreateTenantCommand{TenantName: "Acme", DomainName: "acme.example.com"}

	state.failOn, state.remaining = "group", 1
	_, err := svc.CreateTenant(context.Background(), cmd)
	require.ErrorIs(t, err, errInjected)
	tenant, err := svc.CreateTenant(context.Background(), cmd)
	require.NoError(t, err)

	s := newConsoleSignIn(t, w)
	require.NoError(t, s.signIn(tenant, "https://acme.example.com/oauth/federation/callback"))
	provider, err := w.storage.GetIdentityProviderByAlias(context.Background(), tenant.ID, model.AdminSSOAliasName)
	require.NoError(t, err)
	assert.NotEmpty(t, provider.Config.ClientID, "the console registered its client")
}

// A domain belongs to one tenant: creating a second one for it is refused as a conflict, and the first tenant is
// untouched. The caller can tell that from a failure that is worth repeating.
func TestCreateTenant_ADomainThatIsTakenIsRefusedAsAConflict(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "acme.example.com")
	before := w.footprint(t)

	_, err := w.svc.CreateTenant(context.Background(), port.CreateTenantCommand{TenantName: "Impostor", DomainName: "acme.example.com"})

	require.ErrorIs(t, err, port.ErrAlreadyExists)
	assert.Equal(t, before, w.footprint(t), "nothing of the second attempt is left")
	kept, err := w.storage.ResolveTenantByDomain(context.Background(), "acme.example.com")
	require.NoError(t, err)
	assert.Equal(t, acme.ID, kept.ID)
	assert.Equal(t, "acme.example.com", kept.Name)
}

func newTenantDeleteFixture(t *testing.T, tenant *model.Tenant) (*TenantService, *portmock.AdminStorageMock) {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		return tenant, nil
	})
	// no administrative tenant: there is no console group to remove
	storage.ResolveTenantByDomainMock.Optional().Return(nil, port.ErrTenantNotFound)

	svc := NewTenantService(storage, adminStorage, clock, nil, "unittest", "admin.example.com")
	return svc, adminStorage
}

func TestTenantService_DeleteTenant_SystemTenantIsNeverDeleted(t *testing.T) {
	tenant := &model.Tenant{ID: uuid.New(), Name: "Administrative Tenant", Domain: "admin.example.com", IsSystem: true, IsActive: true}
	svc, adminStorage := newTenantDeleteFixture(t, tenant)

	adminStorage.DeleteTenantMock.Optional().Set(func(ctx context.Context, id uuid.UUID) error {
		t.Error("the system tenant must never reach the storage delete")
		return nil
	})

	// Even a correct confirmation from another tenant's session must not succeed.
	err := svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{
		TenantID:     tenant.ID,
		Confirmation: tenant.Domain,
		Actor:        port.UserActor(uuid.New(), uuid.New(), "local"),
	})
	assert.ErrorIs(t, err, port.ErrSystemManaged)
}

func TestTenantService_DeleteTenant_RequiresTypedConfirmation(t *testing.T) {
	tests := []struct {
		name         string
		confirmation string
	}{
		{name: "empty", confirmation: ""},
		{name: "tenant name instead of domain", confirmation: "Customer Tenant"},
		{name: "wrong case", confirmation: "Customer.Example.COM"},
		{name: "with whitespace", confirmation: " customer.example.com "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant := &model.Tenant{ID: uuid.New(), Name: "Customer Tenant", Domain: "customer.example.com", IsActive: true}
			svc, adminStorage := newTenantDeleteFixture(t, tenant)

			adminStorage.DeleteTenantMock.Optional().Set(func(ctx context.Context, id uuid.UUID) error {
				t.Error("a wrong confirmation must not delete anything")
				return nil
			})

			err := svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{
				TenantID:     tenant.ID,
				Confirmation: tt.confirmation,
				Actor:        port.UserActor(uuid.New(), uuid.New(), "local"),
			})

			var verr *port.ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, "confirmation")
		})
	}
}

func TestTenantService_DeleteTenant_CannotDeleteActingTenant(t *testing.T) {
	tenant := &model.Tenant{ID: uuid.New(), Name: "Customer Tenant", Domain: "customer.example.com", IsActive: true}
	svc, adminStorage := newTenantDeleteFixture(t, tenant)

	adminStorage.DeleteTenantMock.Optional().Set(func(ctx context.Context, id uuid.UUID) error {
		t.Error("the acting tenant must not be deleted")
		return nil
	})

	err := svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{
		TenantID:     tenant.ID,
		Confirmation: tenant.Domain,
		Actor:        port.UserActor(tenant.ID, uuid.New(), "local"),
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
}

func TestTenantService_DeleteTenant_Success(t *testing.T) {
	w := newConsoleWorld(t)
	acme := w.createTenant(t, "customer.example.com")

	err := w.svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{
		TenantID:     acme.ID,
		Confirmation: "customer.example.com",
		Actor:        port.UserActor(w.admin.ID, uuid.New(), "local"),
	})

	require.NoError(t, err)
	_, err = w.storage.ResolveTenantByUUID(context.Background(), acme.ID)
	assert.ErrorIs(t, err, port.ErrTenantNotFound)
}

func TestTenantService_DeleteTenant_UnknownTenant(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		return nil, port.ErrTenantNotFound
	})
	svc := NewTenantService(storage, adminStorage, clock, nil, "unittest", "admin.example.com")

	err := svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{TenantID: uuid.New()})
	assert.ErrorIs(t, err, port.ErrTenantNotFound)
}

// Deleting a tenant also removes what it left in the administrative tenant: the group, and the console client
// registered in it. Another tenant's group stays.
func TestDeleteTenant_RemovesItsConsoleGroupAndClientFromTheAdministrativeTenant(t *testing.T) {
	w := newConsoleWorld(t)
	ctx := context.Background()
	acme := w.createTenant(t, "acme.example.com")
	globex := w.createTenant(t, "globex.example.com")
	group, err := w.consoleGroup(t, acme)
	require.NoError(t, err)
	profile, err := w.storage.GetProfileByName(ctx, w.admin.ID, model.AdminUIProfileName)
	require.NoError(t, err)
	require.NoError(t, w.storage.RegisterApplication(ctx, model.Application{
		ID: uuid.New(), TenantID: w.admin.ID, ProfileID: profile.ID, GroupID: group.ID, ClientID: "dyn_acme", ApplicationName: "acme console", IsEnabled: true,
	}))

	err = w.svc.DeleteTenant(ctx, port.DeleteTenantCommand{TenantID: acme.ID, Confirmation: acme.Domain, Actor: port.UserActor(w.admin.ID, uuid.New(), "local")})

	require.NoError(t, err)
	_, err = w.consoleGroup(t, acme)
	assert.ErrorIs(t, err, port.ErrGroupNotFound, "the group is gone")
	_, _, _, err = w.storage.GetApplicationByClientID(ctx, w.admin.ID, "dyn_acme")
	assert.ErrorIs(t, err, port.ErrApplicationNotFound, "and so is the client registered in it")
	_, err = w.consoleGroup(t, globex)
	assert.NoError(t, err, "the group of another tenant is untouched")
}

func TestDeleteTenant_ATenantWithoutAConsoleGroupIsStillDeleted(t *testing.T) {
	w := newConsoleWorld(t)
	ctx := context.Background()
	acme := w.createTenant(t, "acme.example.com")
	require.NoError(t, w.storage.DeleteApplicationGroupWithApplications(ctx, w.admin.ID, model.ConsoleGroupName(acme.ID)))

	err := w.svc.DeleteTenant(ctx, port.DeleteTenantCommand{TenantID: acme.ID, Confirmation: acme.Domain, Actor: port.UserActor(w.admin.ID, uuid.New(), "local")})

	assert.NoError(t, err, "removing what is not there is not an error")
}
