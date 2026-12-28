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

func TestTenantBootstrapService_BootstrapAdminTenant_InitialCreation(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	tenantUseCase := portmock.NewTenantUseCaseMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	service := NewTenantBootstrapService(storage, adminStorage, tenantUseCase, clock, "unittest")

	domain := "admin.example.com"
	tenantID := uuid.New()

	// 1. ResolveTenantByDomain -> ErrTenantNotFound (forces bootstrapNewTenant)
	storage.ResolveTenantByDomainMock.Expect(minimock.AnyContext, domain).Return(nil, port.ErrTenantNotFound)

	// 2. tenantUseCase.CreateTenant -> returns createdTenant
	defaultPart := int64(1)
	createdTenant := &model.Tenant{
		ID:               tenantID,
		Name:             "Administrative Tenant",
		Domain:           domain,
		IsActive:         true,
		DefaultPartition: &defaultPart,
	}
	tenantUseCase.CreateTenantMock.Set(func(ctx context.Context, cmd port.CreateTenantCommand) (*model.Tenant, error) {
		if cmd.DomainName != domain {
			t.Errorf("expected domain %s, got %s", domain, cmd.DomainName)
		}
		return createdTenant, nil
	})

	// 3. adminStorage.CreateTenant -> saves final master configurations
	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		if tenant.ID != tenantID {
			t.Errorf("expected tenant ID %s, got %s", tenantID, tenant.ID)
		}
		return nil
	})

	// 4. storage.GetEnabledIdentityProviders -> returns empty on first call, then username-password provider
	localIDPID := uuid.New()
	var getEnabledCount int
	storage.GetEnabledIdentityProvidersMock.Set(func(ctx context.Context, tID uuid.UUID) ([]model.IdentityProvider, error) {
		getEnabledCount++
		if getEnabledCount == 1 {
			return nil, port.ErrIdentityProviderNotFound
		}
		return []model.IdentityProvider{
			{ID: localIDPID, IDPType: model.UsernamePasswordIDPType},
		}, nil
	})

	// 5. storage.ResolveTenantByUUID -> returns tenant
	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, tID uuid.UUID) (*model.Tenant, error) {
		return createdTenant, nil
	})

	// 6. adminStorage.CreateIdentityProvider -> registers local username-password provider
	adminStorage.CreateIdentityProviderMock.Set(func(ctx context.Context, tID uuid.UUID, provider model.IdentityProvider) error {
		if tID != tenantID {
			t.Errorf("expected tenant ID %s, got %s", tenantID, tID)
		}
		if provider.IDPType != model.UsernamePasswordIDPType {
			t.Errorf("expected provider type %s, got %s", model.UsernamePasswordIDPType, provider.IDPType)
		}
		return nil
	})

	// 7. storage.GetApplicationByClientID -> returns ErrApplicationNotFound to trigger ensureAdminApplicationProfileAndGroup
	storage.GetApplicationByClientIDMock.Expect(minimock.AnyContext, tenantID, "admin_ui").Return(nil, nil, nil, port.ErrApplicationNotFound)

	// 8. adminStorage.CreateApplicationProfile -> registers app profile
	adminStorage.CreateApplicationProfileMock.Set(func(ctx context.Context, tID uuid.UUID, profile model.ApplicationProfile) error {
		return nil
	})

	// 9. adminStorage.CreateApplicationGroup -> registers app group
	adminStorage.CreateApplicationGroupMock.Set(func(ctx context.Context, tID uuid.UUID, group model.ApplicationGroup) error {
		return nil
	})

	// 10. adminStorage.CreateApplication -> registers app
	adminStorage.CreateApplicationMock.Set(func(ctx context.Context, tID uuid.UUID, app model.Application) error {
		return nil
	})

	tenant, err := service.BootstrapAdminTenant(context.Background(), domain)
	if err != nil {
		t.Fatalf("unexpected error during initial bootstrap: %v", err)
	}

	if tenant == nil {
		t.Fatal("expected returned tenant to be non-nil")
	}
	if tenant.Domain != domain {
		t.Errorf("expected tenant domain %s, got %s", domain, tenant.Domain)
	}
}

func TestTenantBootstrapService_BootstrapAdminTenant_OidcProviderPreExists(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	tenantUseCase := portmock.NewTenantUseCaseMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	service := NewTenantBootstrapService(storage, adminStorage, tenantUseCase, clock, "unittest")

	domain := "admin.example.com"
	tenantID := uuid.New()

	// 1. ResolveTenantByDomain -> ErrTenantNotFound (forces bootstrapNewTenant)
	storage.ResolveTenantByDomainMock.Expect(minimock.AnyContext, domain).Return(nil, port.ErrTenantNotFound)

	// 2. tenantUseCase.CreateTenant -> returns createdTenant
	defaultPart := int64(1)
	createdTenant := &model.Tenant{
		ID:               tenantID,
		Name:             "Administrative Tenant",
		Domain:           domain,
		IsActive:         true,
		DefaultPartition: &defaultPart,
	}
	tenantUseCase.CreateTenantMock.Set(func(ctx context.Context, cmd port.CreateTenantCommand) (*model.Tenant, error) {
		return createdTenant, nil
	})

	// 3. adminStorage.CreateTenant -> saves final master configurations
	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		return nil
	})

	// 4. GetEnabledIdentityProviders returns an OIDC provider first (pre-existing)
	var getEnabledCount int
	storage.GetEnabledIdentityProvidersMock.Set(func(ctx context.Context, tID uuid.UUID) ([]model.IdentityProvider, error) {
		getEnabledCount++
		if getEnabledCount == 1 {
			// Pre-existing OIDC provider
			return []model.IdentityProvider{
				{ID: uuid.New(), IDPType: model.OpenIDConnectIDPType},
			}, nil
		}
		// Second call (in Stage 4 setup) returns the registered local login provider
		return []model.IdentityProvider{
			{ID: uuid.New(), IDPType: model.UsernamePasswordIDPType},
		}, nil
	})

	// 5. storage.ResolveTenantByUUID -> returns tenant
	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, tID uuid.UUID) (*model.Tenant, error) {
		return createdTenant, nil
	})

	// 6. adminStorage.CreateIdentityProvider -> MUST be called for UsernamePasswordIDPType
	var createIDPCallCount int
	adminStorage.CreateIdentityProviderMock.Set(func(ctx context.Context, tID uuid.UUID, provider model.IdentityProvider) error {
		createIDPCallCount++
		if provider.IDPType != model.UsernamePasswordIDPType {
			t.Errorf("expected provider type %s, got %s", model.UsernamePasswordIDPType, provider.IDPType)
		}
		return nil
	})

	// 7. GetApplicationByClientID -> returns ErrApplicationNotFound
	storage.GetApplicationByClientIDMock.Expect(minimock.AnyContext, tenantID, "admin_ui").Return(nil, nil, nil, port.ErrApplicationNotFound)

	// 8. adminStorage.CreateApplicationProfile -> registers app profile
	adminStorage.CreateApplicationProfileMock.Set(func(ctx context.Context, tID uuid.UUID, profile model.ApplicationProfile) error {
		return nil
	})

	// 9. adminStorage.CreateApplicationGroup -> registers app group
	adminStorage.CreateApplicationGroupMock.Set(func(ctx context.Context, tID uuid.UUID, group model.ApplicationGroup) error {
		return nil
	})

	// 10. adminStorage.CreateApplication -> registers app
	adminStorage.CreateApplicationMock.Set(func(ctx context.Context, tID uuid.UUID, app model.Application) error {
		return nil
	})

	_, err := service.BootstrapAdminTenant(context.Background(), domain)
	if err != nil {
		t.Fatalf("unexpected error during initial bootstrap: %v", err)
	}

	if createIDPCallCount != 1 {
		t.Errorf("expected CreateIdentityProvider to be called exactly 1 time for username-password IDP, called %d times", createIDPCallCount)
	}
}

func TestTenantBootstrapService_BootstrapAdminTenant_GroupMatchesLocalIDP(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	tenantUseCase := portmock.NewTenantUseCaseMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	service := NewTenantBootstrapService(storage, adminStorage, tenantUseCase, clock, "unittest")

	domain := "admin.example.com"
	tenantID := uuid.New()

	storage.ResolveTenantByDomainMock.Expect(minimock.AnyContext, domain).Return(nil, port.ErrTenantNotFound)

	defaultPart := int64(1)
	createdTenant := &model.Tenant{
		ID:               tenantID,
		Name:             "Administrative Tenant",
		Domain:           domain,
		IsActive:         true,
		DefaultPartition: &defaultPart,
	}
	tenantUseCase.CreateTenantMock.Set(func(ctx context.Context, cmd port.CreateTenantCommand) (*model.Tenant, error) {
		return createdTenant, nil
	})

	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		return nil
	})

	oidcProviderID := uuid.New()
	localProviderID := uuid.New()

	// Mock GetEnabledIdentityProviders to return the OIDC provider FIRST (index 0) and the local provider SECOND
	storage.GetEnabledIdentityProvidersMock.Set(func(ctx context.Context, tID uuid.UUID) ([]model.IdentityProvider, error) {
		return []model.IdentityProvider{
			{ID: oidcProviderID, IDPType: model.OpenIDConnectIDPType, Alias: "admin-sso", Enabled: true},
			{ID: localProviderID, IDPType: model.UsernamePasswordIDPType, Enabled: true},
		}, nil
	})

	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, tID uuid.UUID) (*model.Tenant, error) {
		return createdTenant, nil
	})

	storage.GetApplicationByClientIDMock.Expect(minimock.AnyContext, tenantID, "admin_ui").Return(nil, nil, nil, port.ErrApplicationNotFound)

	adminStorage.CreateApplicationProfileMock.Set(func(ctx context.Context, tID uuid.UUID, profile model.ApplicationProfile) error {
		return nil
	})

	// EXPECT: the admin group MUST map allowed IDPs based on group name
	adminStorage.CreateApplicationGroupMock.Set(func(ctx context.Context, tID uuid.UUID, group model.ApplicationGroup) error {
		switch group.GroupName {
		case model.LocalAdminUIGroupName:
			if group.DefaultIDPID == nil || *group.DefaultIDPID != localProviderID {
				t.Errorf("expected local admin group DefaultIDPID to be local provider %s, got %v", localProviderID, group.DefaultIDPID)
			}
			if len(group.AllowedIDPIDs) != 1 || group.AllowedIDPIDs[0] != localProviderID {
				t.Errorf("expected local admin group AllowedIDPIDs to contain only local provider %s, got %v", localProviderID, group.AllowedIDPIDs)
			}
		case model.AdminUIGroupName:
			if group.DefaultIDPID == nil || *group.DefaultIDPID != oidcProviderID {
				t.Errorf("expected federated admin group DefaultIDPID to be oidc provider %s, got %v", oidcProviderID, group.DefaultIDPID)
			}
			if len(group.AllowedIDPIDs) != 1 || group.AllowedIDPIDs[0] != oidcProviderID {
				t.Errorf("expected federated admin group AllowedIDPIDs to contain only oidc provider %s, got %v", oidcProviderID, group.AllowedIDPIDs)
			}
		default:
			t.Errorf("unexpected application group created: %s", group.GroupName)
		}
		return nil
	})

	adminStorage.CreateApplicationMock.Set(func(ctx context.Context, tID uuid.UUID, app model.Application) error {
		return nil
	})

	_, err := service.BootstrapAdminTenant(context.Background(), domain)
	if err != nil {
		t.Fatalf("unexpected error during bootstrap: %v", err)
	}
}

func TestWithRequiredRedirects_AddsOnlyWhatIsMissing(t *testing.T) {
	merged, changed := withRequiredRedirects([]string{"https://a/x", "https://b/y"}, []string{"https://b/y", "https://c/z"})

	assert.True(t, changed)
	assert.Equal(t, []string{"https://a/x", "https://b/y", "https://c/z"}, merged, "operator entries stay, nothing is duplicated")

	_, changed = withRequiredRedirects(merged, []string{"https://c/z"})
	assert.False(t, changed, "nothing to add means nothing to save")
}

func newBootstrapFixture(t *testing.T, providers []model.IdentityProvider) (*TenantBootstrapService, *portmock.AdminStorageMock, string) {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	tenantUseCase := portmock.NewTenantUseCaseMock(ctrl)
	clock := portmock.NewMockClock(time.Now())

	svc := NewTenantBootstrapService(storage, adminStorage, tenantUseCase, clock, "unittest")

	domain := "admin.example.com"
	tenantID := uuid.New()
	defaultPart := int64(1)
	created := &model.Tenant{ID: tenantID, Name: "Administrative Tenant", Domain: domain, IsActive: true, DefaultPartition: &defaultPart}

	storage.ResolveTenantByDomainMock.Expect(minimock.AnyContext, domain).Return(nil, port.ErrTenantNotFound)
	tenantUseCase.CreateTenantMock.Set(func(ctx context.Context, cmd port.CreateTenantCommand) (*model.Tenant, error) {
		return created, nil
	})
	storage.GetEnabledIdentityProvidersMock.Set(func(ctx context.Context, tID uuid.UUID) ([]model.IdentityProvider, error) {
		return providers, nil
	})
	storage.ResolveTenantByUUIDMock.Set(func(ctx context.Context, tID uuid.UUID) (*model.Tenant, error) {
		return created, nil
	})
	storage.GetApplicationByClientIDMock.Expect(minimock.AnyContext, tenantID, "admin_ui").Return(nil, nil, nil, port.ErrApplicationNotFound)

	return svc, adminStorage, domain
}

func TestTenantBootstrapService_FlagsEverythingAsSystemManaged(t *testing.T) {
	localID := uuid.New()
	ssoID := uuid.New()
	svc, adminStorage, domain := newBootstrapFixture(t, []model.IdentityProvider{
		{ID: ssoID, IDPType: model.OpenIDConnectIDPType, Alias: "admin-sso", Enabled: true},
		{ID: localID, IDPType: model.UsernamePasswordIDPType, Enabled: true},
	})

	var savedTenant model.Tenant
	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		savedTenant = tenant
		return nil
	})
	adminStorage.CreateApplicationProfileMock.Set(func(ctx context.Context, tID uuid.UUID, p model.ApplicationProfile) error {
		assert.True(t, p.IsSystem, "admin profile must be system-managed")
		return nil
	})
	adminStorage.CreateApplicationGroupMock.Set(func(ctx context.Context, tID uuid.UUID, g model.ApplicationGroup) error {
		assert.True(t, g.IsSystem, "group %s must be system-managed", g.GroupName)
		return nil
	})
	adminStorage.CreateApplicationMock.Set(func(ctx context.Context, tID uuid.UUID, app model.Application) error {
		assert.True(t, app.IsSystem, "admin application must be system-managed")
		return nil
	})

	_, err := svc.BootstrapAdminTenant(context.Background(), domain)
	require.NoError(t, err)
	assert.True(t, savedTenant.IsSystem, "admin tenant must be system-managed")
}

func TestTenantBootstrapService_NoAdminSSO_LeavesGroupWithoutDefault(t *testing.T) {
	localID := uuid.New()
	svc, adminStorage, domain := newBootstrapFixture(t, []model.IdentityProvider{
		{ID: localID, IDPType: model.UsernamePasswordIDPType, Enabled: true},
	})

	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error { return nil })
	adminStorage.CreateApplicationProfileMock.Set(func(ctx context.Context, tID uuid.UUID, p model.ApplicationProfile) error { return nil })
	adminStorage.CreateApplicationMock.Set(func(ctx context.Context, tID uuid.UUID, app model.Application) error { return nil })
	adminStorage.CreateApplicationGroupMock.Set(func(ctx context.Context, tID uuid.UUID, g model.ApplicationGroup) error {
		if g.GroupName == model.AdminUIGroupName {
			assert.Nil(t, g.DefaultIDPID, "a missing admin SSO provider must not be persisted as uuid.Nil")
			assert.NotNil(t, g.AllowedIDPIDs, "allowed providers must be an empty slice, never nil")
			assert.Empty(t, g.AllowedIDPIDs)
		}
		return nil
	})

	_, err := svc.BootstrapAdminTenant(context.Background(), domain)
	require.NoError(t, err)
}

// A tenant switched off by hand must not lock every administrator out for good: the bootstrap that runs at every
// start forces the administrative tenant back on.
func TestTenantBootstrapService_ReactivatesAnInactiveAdministrativeTenant(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	adminStorage := portmock.NewAdminStorageMock(ctrl)
	svc := NewTenantBootstrapService(storage, adminStorage, portmock.NewTenantUseCaseMock(ctrl), portmock.NewMockClock(time.Now()), "unittest")

	domain := "admin.example.com"
	part := int64(1)
	existing := &model.Tenant{ID: uuid.New(), Domain: domain, Scheme: "https", IsSystem: true, IsActive: false, DefaultPartition: &part}
	storage.ResolveTenantByDomainMock.Return(existing, nil)

	var saved []model.Tenant
	adminStorage.CreateTenantMock.Set(func(ctx context.Context, tenant model.Tenant) error {
		saved = append(saved, tenant)
		return nil
	})
	// The rest of the bootstrap (provider and application checks) is not what this test is about.
	storage.GetEnabledIdentityProvidersMock.Optional().Return([]model.IdentityProvider{{ID: uuid.New(), IDPType: model.UsernamePasswordIDPType, Enabled: true}}, nil)
	storage.ResolveTenantByUUIDMock.Optional().Return(existing, nil)
	storage.GetApplicationByClientIDMock.Optional().Return(nil, nil, nil, nil)
	adminStorage.CreateApplicationProfileMock.Optional().Return(nil)
	adminStorage.CreateApplicationGroupMock.Optional().Return(nil)
	adminStorage.CreateApplicationMock.Optional().Return(nil)

	tenant, err := svc.BootstrapAdminTenant(context.Background(), domain)

	require.NoError(t, err)
	assert.True(t, tenant.IsActive)
	require.NotEmpty(t, saved, "the corrected tenant is written back")
	assert.True(t, saved[0].IsActive)
}
