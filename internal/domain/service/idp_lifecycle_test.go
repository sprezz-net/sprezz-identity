package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type idpFixture struct {
	svc      *service.IdentityProviderService
	storage  *portmock.StorageMock
	admin    *portmock.AdminStorageMock
	tenantID uuid.UUID
	actor    port.AdminActor
	events   *tenantEvents
}

func newIDPFixture(t *testing.T) *idpFixture {
	t.Helper()
	mc := minimock.NewController(t)
	storage, admin := portmock.NewStorageMock(mc), portmock.NewAdminStorageMock(mc)
	tenantID, events := uuid.New(), &tenantEvents{}
	storage.ResolveTenantByUUIDMock.Optional().Set(func(_ context.Context, id uuid.UUID) (*model.Tenant, error) {
		return &model.Tenant{ID: id, Domain: "idps.example.com", IsActive: true}, nil
	})
	// A transaction runs its function over the same mocks, and what it writes to the audit store is kept in the recorder, dropped when
	// the function fails, as a transaction that is rolled back drops it.
	storage.InTransactionMock.Optional().Set(func(_ context.Context, fn func(port.Storage) error) error {
		before := len(events.stored)
		if err := fn(txRepo{storage, admin, events}); err != nil {
			events.stored = events.stored[:before]
			return err
		}
		return nil
	})
	storage.RevokeIdentityProviderGrantsMock.Optional().Return(nil)
	return &idpFixture{
		svc:      service.NewIdentityProviderService(storage, admin, portmock.NewCryptoMock(mc), portmock.NewMockClock(time.Now()), nil).WithEvent(events),
		storage:  storage,
		admin:    admin,
		tenantID: tenantID,
		actor:    actorOf(tenantID),
		events:   events,
	}
}

// createCommand is the command that makes a provider, by the administrator of the tenant.
func (f *idpFixture) createCommand(p model.IdentityProvider) port.CreateIdentityProviderCommand {
	return port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: p}
}

// storedOIDC is a fully configured provider, including settings no page card edits.
func storedOIDC() model.IdentityProvider {
	return model.IdentityProvider{
		ID: uuid.New(), Name: "Corp", Alias: "corp", IDPType: model.OpenIDConnectIDPType, Enabled: true, PartitionID: 1,
		Issuer: "https://idp.example.com",
		Config: model.IdentityProviderConfig{
			DiscoveryEndpoint: "https://idp.example.com/.well-known/openid-configuration",
			ClientID:          "sprezz", ClientSecret: "s3cret", AuthenticationMethod: "client_secret_basic",
			Scopes: []string{"openid"}, AAL: 2, IAL: 2, PkceEnabled: true,
			DomainAliases: []string{"example.com"}, AutoProvisionUser: true, AutoVerifyEmail: true,
			AllowDecoupling: true, UserIdentifierClaim: "sub",
			AcrToTuple: map[string]model.AcrTuple{"gold": {AAL: 3, IAL: 2}},
		},
	}
}

func (f *idpFixture) stubStored(p model.IdentityProvider) {
	f.storage.GetIdentityProviderByUUIDMock.Set(func(ctx context.Context, tID, id uuid.UUID) (*model.IdentityProvider, error) {
		clone := p
		return &clone, nil
	})
}

func (f *idpFixture) captureSave() *model.IdentityProvider {
	saved := &model.IdentityProvider{}
	f.admin.CreateIdentityProviderMock.Set(func(ctx context.Context, tID uuid.UUID, p model.IdentityProvider) error {
		*saved = p
		return nil
	})
	return saved
}

// The bug this guards against: the old handler rebuilt the whole config from the posted form, so every save wiped
// the settings the form did not contain.
func TestPatchIdentityProvider_UnseenConfigurationSurvivesEverySection(t *testing.T) {
	sections := []port.PatchIdentityProviderCommand{
		{Section: port.IDPSectionGeneral, Name: "Renamed", Enabled: true},
		{Section: port.IDPSectionCredentials, ClientID: "sprezz"},
		{Section: port.IDPSectionAssurance, AAL: 2, IAL: 2, AcrToTuple: map[string]model.AcrTuple{"gold": {AAL: 3, IAL: 2}}},
	}

	for _, cmd := range sections {
		t.Run(string(cmd.Section), func(t *testing.T) {
			f := newIDPFixture(t)
			before := storedOIDC()
			f.stubStored(before)
			saved := f.captureSave()

			cmd.TenantID, cmd.ID, cmd.Actor = f.tenantID, before.ID, f.actor
			require.NoError(t, f.svc.PatchIdentityProvider(context.Background(), cmd))

			assert.Equal(t, []string{"example.com"}, saved.Config.DomainAliases, "domain aliases are kept")
			assert.True(t, saved.Config.AutoProvisionUser)
			assert.True(t, saved.Config.AutoVerifyEmail)
			assert.True(t, saved.Config.AllowDecoupling)
			assert.True(t, saved.Config.PkceEnabled)
			assert.Equal(t, "sub", saved.Config.UserIdentifierClaim)
			assert.Equal(t, "https://idp.example.com", saved.Issuer)
			assert.Equal(t, before.Alias, saved.Alias, "the alias is never changed by a patch")
			assert.Equal(t, before.PartitionID, saved.PartitionID)
			assert.Equal(t, before.IDPType, saved.IDPType)
		})
	}
}

func TestPatchIdentityProvider_CredentialsSecretIsWriteOnly(t *testing.T) {
	f := newIDPFixture(t)
	before := storedOIDC()
	f.stubStored(before)
	saved := f.captureSave()

	t.Run("an empty secret keeps the stored one", func(t *testing.T) {
		require.NoError(t, f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
			Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionCredentials, ClientID: "new-client",
		}))
		assert.Equal(t, "new-client", saved.Config.ClientID)
		assert.Equal(t, "s3cret", saved.Config.ClientSecret)
	})

	t.Run("a new secret replaces it", func(t *testing.T) {
		require.NoError(t, f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
			Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionCredentials, ClientID: "sprezz", ClientSecret: "rotated",
		}))
		assert.Equal(t, "rotated", saved.Config.ClientSecret)
	})

	t.Run("clearing is refused while the client needs a secret", func(t *testing.T) {
		err := f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
			Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionCredentials, ClientID: "sprezz", ClearSecret: true,
		})
		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "client_secret")
	})
}

func TestPatchIdentityProvider_SectionFieldsLandWhereExpected(t *testing.T) {
	f := newIDPFixture(t)
	before := storedOIDC()
	f.stubStored(before)
	saved := f.captureSave()

	require.NoError(t, f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
		Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionBehavior,
		Scopes: []string{"openid", "profile"}, UserIdentifierClaim: "email", DomainAliases: []string{"corp.example.com"},
		AutoProvisionUser: false, AutoVerifyEmail: true,
	}))
	assert.Equal(t, []string{"openid", "profile"}, saved.Config.Scopes)
	assert.Equal(t, "email", saved.Config.UserIdentifierClaim)
	assert.Equal(t, []string{"corp.example.com"}, saved.Config.DomainAliases)
	assert.False(t, saved.Config.AutoProvisionUser)
	assert.Equal(t, "s3cret", saved.Config.ClientSecret, "other sections are untouched")
}

func TestPatchIdentityProvider_InvalidContentIsNeverStored(t *testing.T) {
	f := newIDPFixture(t)
	before := storedOIDC()
	f.stubStored(before)
	f.admin.CreateIdentityProviderMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, p model.IdentityProvider) error {
		t.Error("an invalid provider must not be stored")
		return nil
	})

	err := f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
		Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionConnection,
		DiscoveryEndpoint: "http://insecure.example.com", Issuer: "https://idp.example.com", AuthenticationMethod: "client_secret_basic",
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "discovery_endpoint")
}

func TestPatchIdentityProvider_SystemProviderIsRefused(t *testing.T) {
	f := newIDPFixture(t)
	system := storedOIDC()
	system.IsSystem = true
	f.stubStored(system)

	err := f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
		Actor: f.actor, TenantID: f.tenantID, ID: system.ID, Section: port.IDPSectionGeneral, Name: "x",
	})
	assert.ErrorIs(t, err, port.ErrSystemManaged)
}

func TestPatchIdentityProvider_UnknownSection(t *testing.T) {
	f := newIDPFixture(t)
	p := storedOIDC()
	f.stubStored(p)

	err := f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, ID: p.ID, Section: "bogus"})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
}

func TestUpdateIdentityProvider_CannotChangeAliasTypeOrPartition(t *testing.T) {
	f := newIDPFixture(t)
	before := storedOIDC()
	f.stubStored(before)
	saved := f.captureSave()

	edited := before
	edited.Alias, edited.PartitionID, edited.IDPType = "hijack", 99, model.UsernamePasswordIDPType
	edited.IsSystem = true

	_, err := f.svc.UpdateIdentityProvider(context.Background(), port.UpdateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: edited})
	require.NoError(t, err)
	assert.Equal(t, before.Alias, saved.Alias, "the conflict key is taken from the stored provider")
	assert.Equal(t, before.PartitionID, saved.PartitionID)
	assert.Equal(t, before.IDPType, saved.IDPType)
	assert.False(t, saved.IsSystem, "an update can never flag a provider as system-managed")
}

func TestCreateIdentityProvider_Rules(t *testing.T) {
	t.Run("a second local provider in a partition is refused", func(t *testing.T) {
		f := newIDPFixture(t)
		f.storage.GetIdentityProvidersMock.Return([]model.IdentityProvider{
			{ID: uuid.New(), IDPType: model.UsernamePasswordIDPType, PartitionID: 1, Alias: "username-password"},
		}, nil)
		f.admin.CreateIdentityProviderMock.Optional().Return(nil)

		_, err := f.svc.CreateIdentityProvider(context.Background(), f.createCommand(model.IdentityProvider{
			Name: "Local 2", Alias: "local-2", IDPType: model.UsernamePasswordIDPType, PartitionID: 1,
		}))

		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "idp_type")
	})

	t.Run("a duplicate alias is refused", func(t *testing.T) {
		f := newIDPFixture(t)
		existing := storedOIDC()
		f.storage.GetIdentityProvidersMock.Return([]model.IdentityProvider{existing}, nil)

		dup := storedOIDC()
		_, err := f.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: dup})

		var verr *port.ValidationError
		require.ErrorAs(t, err, &verr)
		assert.Contains(t, verr.Fields, "alias")
	})

	t.Run("the admin use case can never create a system provider", func(t *testing.T) {
		f := newIDPFixture(t)
		f.storage.GetIdentityProvidersMock.Return(nil, nil)
		saved := f.captureSave()

		input := storedOIDC()
		input.IsSystem = true
		created, err := f.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: input})
		require.NoError(t, err)
		assert.False(t, created.IsSystem)
		assert.False(t, saved.IsSystem)
		assert.NotEqual(t, input.ID, created.ID, "the ID is always generated")
	})

	t.Run("new local providers get secure defaults", func(t *testing.T) {
		f := newIDPFixture(t)
		f.storage.GetIdentityProvidersMock.Return(nil, nil)
		saved := f.captureSave()

		_, err := f.svc.CreateIdentityProvider(context.Background(), f.createCommand(model.IdentityProvider{
			Name: "Local", Alias: "username-password", IDPType: model.UsernamePasswordIDPType, PartitionID: 1,
		}))
		require.NoError(t, err)
		assert.Equal(t, 5, saved.Config.MaxFailedVerificationCount)
		assert.Equal(t, 900, saved.Config.PasswordBlockedTime)
		assert.Equal(t, 1, saved.Config.AAL)
	})
}

// idp_hint, the login page and the console resolve a provider by alias alone, so an alias identifies exactly one
// provider in a tenant: another type or another partition does not make it a different alias.
func TestCreateIdentityProvider_AliasIsUniqueInTheWholeTenant(t *testing.T) {
	existing := storedOIDC() // alias "corp", OIDC, partition 1

	cases := map[string]model.IdentityProvider{
		"same type and partition":      {Name: "Corp 2", Alias: "corp", IDPType: model.OpenIDConnectIDPType, PartitionID: 1},
		"same type, another partition": {Name: "Corp 2", Alias: "corp", IDPType: model.OpenIDConnectIDPType, PartitionID: 2},
		"another type, same partition": {Name: "Corp 2", Alias: "corp", IDPType: model.UsernamePasswordIDPType, PartitionID: 1},
		"another type and partition":   {Name: "Corp 2", Alias: "corp", IDPType: model.UsernamePasswordIDPType, PartitionID: 2},
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			f := newIDPFixture(t) // strict admin storage: nothing is saved
			f.storage.GetIdentityProvidersMock.Return([]model.IdentityProvider{existing}, nil)
			if input.IDPType == model.OpenIDConnectIDPType {
				input.Issuer = existing.Issuer
				input.Config = existing.Config
			}

			_, err := f.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: input})

			var verr *port.ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, "alias")
		})
	}
}

func TestCreateIdentityProvider_TheAdminConsoleAliasCannotBeTaken(t *testing.T) {
	f := newIDPFixture(t)
	system := model.IdentityProvider{ID: uuid.New(), Alias: model.AdminSSOAliasName, IDPType: model.OpenIDConnectIDPType, PartitionID: 7, IsSystem: true}
	f.storage.GetIdentityProvidersMock.Return([]model.IdentityProvider{system}, nil)

	_, err := f.svc.CreateIdentityProvider(context.Background(), f.createCommand(model.IdentityProvider{
		Name: "Squatter", Alias: model.AdminSSOAliasName, IDPType: model.UsernamePasswordIDPType, PartitionID: 1,
	}))

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "alias", "the system provider created with the tenant already holds the alias")
}

func TestCreateIdentityProvider_ADifferentAliasIsFreeEvenInAnotherPartition(t *testing.T) {
	f := newIDPFixture(t)
	f.storage.GetIdentityProvidersMock.Return([]model.IdentityProvider{storedOIDC()}, nil)
	saved := f.captureSave()

	other := storedOIDC()
	other.Alias, other.PartitionID = "partner", 2
	_, err := f.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: other})

	require.NoError(t, err)
	assert.Equal(t, "partner", saved.Alias)
}

func (f *idpFixture) stubUsage(id uuid.UUID, users int, groups ...string) {
	f.admin.GetIdentityProviderUsageMock.Return([]model.IdentityProviderUsage{
		{ProviderID: id, LinkedUsers: users, GroupNames: groups},
	}, nil)
}

func TestDeleteIdentityProvider_SystemProviderIsRefused(t *testing.T) {
	f := newIDPFixture(t)
	system := storedOIDC()
	system.IsSystem = true
	f.stubStored(system)
	f.admin.DeleteIdentityProviderMock.Optional().Set(func(ctx context.Context, tID, id uuid.UUID) error {
		t.Error("a system provider must never reach storage deletion")
		return nil
	})

	err := f.svc.DeleteIdentityProvider(context.Background(), port.DeleteIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, ID: system.ID})
	assert.ErrorIs(t, err, port.ErrSystemManaged)
}

func TestDeleteIdentityProvider_ProviderUsedByGroupIsRefused(t *testing.T) {
	f := newIDPFixture(t)
	p := storedOIDC()
	f.stubStored(p)
	f.stubUsage(p.ID, 3, "Staff")
	f.admin.DeleteIdentityProviderMock.Optional().Set(func(ctx context.Context, tID, id uuid.UUID) error {
		t.Error("a provider allowed by a group must not be deleted")
		return nil
	})

	err := f.svc.DeleteIdentityProvider(context.Background(), port.DeleteIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, ID: p.ID})
	assert.ErrorIs(t, err, port.ErrInUse)
}

func TestDeleteIdentityProvider_UnusedProviderIsDeleted(t *testing.T) {
	f := newIDPFixture(t)
	p := storedOIDC()
	f.stubStored(p)
	f.stubUsage(p.ID, 0)
	f.admin.DeleteIdentityProviderMock.Return(nil)

	require.NoError(t, f.svc.DeleteIdentityProvider(context.Background(), port.DeleteIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, ID: p.ID}))
}

func TestDeleteIdentityProvider_UnknownProvider(t *testing.T) {
	f := newIDPFixture(t)
	f.storage.GetIdentityProviderByUUIDMock.Return(nil, port.ErrIdentityProviderNotFound)

	err := f.svc.DeleteIdentityProvider(context.Background(), port.DeleteIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, ID: uuid.New()})
	assert.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

func TestDescribeIdentityProviderDeletion_ReportsImpact(t *testing.T) {
	f := newIDPFixture(t)
	id := uuid.New()
	f.stubUsage(id, 12, "Staff", "Contractors")

	impact, err := f.svc.DescribeIdentityProviderDeletion(context.Background(), f.tenantID, id)
	require.NoError(t, err)
	assert.Equal(t, 12, impact.LinkedUsers, "users who would lose this sign-in method")
	assert.Equal(t, []string{"Staff", "Contractors"}, impact.GroupNames)
}

func newDiscoveryFixture(t *testing.T) (*idpFixture, *portmock.FederationClientMock) {
	t.Helper()
	mc := minimock.NewController(t)
	fed := portmock.NewFederationClientMock(mc)
	f := newIDPFixture(t)
	f.svc = service.NewIdentityProviderService(f.storage, f.admin, portmock.NewCryptoMock(mc), portmock.NewMockClock(time.Now()), fed).WithEvent(f.events)
	return f, fed
}

func TestPatchIdentityProvider_ConnectionTakesTheIssuerFromTheProviderNotTheForm(t *testing.T) {
	f, fed := newDiscoveryFixture(t)
	before := storedOIDC()
	f.stubStored(before)
	saved := f.captureSave()
	fed.FetchOIDCDiscoveryMetadataMock.Return(&model.OIDCDiscoveryMetadata{
		Issuer: "https://login.example.com", AuthorizationEndpoint: "https://login.example.com/auth",
	}, nil)

	err := f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
		Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionConnection,
		DiscoveryEndpoint:    "https://login.example.com/.well-known/openid-configuration",
		Issuer:               "https://attacker.example.net", // a forged value must be ignored
		AuthenticationMethod: "client_secret_basic",
	})

	require.NoError(t, err)
	assert.Equal(t, "https://login.example.com", saved.Issuer)
	assert.Contains(t, saved.Config.DiscoveryResult, "login.example.com/auth", "the metadata snapshot is stored")
}

func TestPatchIdentityProvider_UnreachableDiscoveryBlocksTheSave(t *testing.T) {
	f, fed := newDiscoveryFixture(t)
	before := storedOIDC()
	f.stubStored(before)
	f.admin.CreateIdentityProviderMock.Optional().Set(func(ctx context.Context, tID uuid.UUID, p model.IdentityProvider) error {
		t.Error("a provider whose metadata cannot be fetched must not be saved")
		return nil
	})
	fed.FetchOIDCDiscoveryMetadataMock.Return(nil, errors.New("dial tcp 10.0.0.5: connection refused"))

	err := f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
		Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionConnection,
		DiscoveryEndpoint: "https://idp.example.com/.well-known/openid-configuration", AuthenticationMethod: "client_secret_basic",
	})

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "discovery_endpoint")
	assert.NotContains(t, verr.Fields["discovery_endpoint"], "10.0.0.5", "network details never reach the admin")
}

func TestPatchIdentityProvider_OtherSectionsDoNotContactTheProvider(t *testing.T) {
	f, _ := newDiscoveryFixture(t) // a strict mock: any fetch would fail the test
	before := storedOIDC()
	f.stubStored(before)
	f.captureSave()

	require.NoError(t, f.svc.PatchIdentityProvider(context.Background(), port.PatchIdentityProviderCommand{
		Actor: f.actor, TenantID: f.tenantID, ID: before.ID, Section: port.IDPSectionGeneral, Name: "Renamed", Enabled: true,
	}))
}

func TestCreateIdentityProvider_FetchesMetadataAndRejectsPlainHTTP(t *testing.T) {
	f, fed := newDiscoveryFixture(t)
	f.storage.GetIdentityProvidersMock.Return(nil, nil)
	saved := f.captureSave()
	fed.FetchOIDCDiscoveryMetadataMock.Return(&model.OIDCDiscoveryMetadata{Issuer: "https://idp.example.com"}, nil)

	input := storedOIDC()
	input.Issuer = ""
	created, err := f.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: input})
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com", created.Issuer)
	assert.Equal(t, "https://idp.example.com", saved.Issuer)

	insecure := storedOIDC()
	insecure.Config.DiscoveryEndpoint = "http://idp.example.com/.well-known/openid-configuration"
	_, err = f.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: f.actor, TenantID: f.tenantID, Provider: insecure})
	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "discovery_endpoint")
}
