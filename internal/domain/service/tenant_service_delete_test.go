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
		TenantID:       tenant.ID,
		Confirmation:   tenant.Domain,
		ActingTenantID: uuid.New(),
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
				TenantID:       tenant.ID,
				Confirmation:   tt.confirmation,
				ActingTenantID: uuid.New(),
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
		TenantID:       tenant.ID,
		Confirmation:   tenant.Domain,
		ActingTenantID: tenant.ID,
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
}

func TestTenantService_DeleteTenant_Success(t *testing.T) {
	tenant := &model.Tenant{ID: uuid.New(), Name: "Customer Tenant", Domain: "customer.example.com", IsActive: true}
	svc, adminStorage := newTenantDeleteFixture(t, tenant)

	adminStorage.DeleteTenantMock.Set(func(ctx context.Context, id uuid.UUID) error {
		assert.Equal(t, tenant.ID, id)
		return nil
	})

	err := svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{
		TenantID:       tenant.ID,
		Confirmation:   "customer.example.com",
		ActingTenantID: uuid.New(),
		ActingUserID:   "admin-user",
	})
	require.NoError(t, err)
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

	err = w.svc.DeleteTenant(ctx, port.DeleteTenantCommand{TenantID: acme.ID, Confirmation: acme.Domain, ActingTenantID: w.admin.ID})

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

	err := w.svc.DeleteTenant(ctx, port.DeleteTenantCommand{TenantID: acme.ID, Confirmation: acme.Domain, ActingTenantID: w.admin.ID})

	assert.NoError(t, err, "removing what is not there is not an error")
}
