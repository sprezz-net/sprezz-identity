package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"
	"sprezz-identity/internal/domain/service"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The applications of a tenant, from the console's point of view: created with a secret that is shown once, edited,
// switched off, given a new secret, listed and removed. The storage is the real in-memory one, so what each call did is
// read back from it; the only stand-in is the password hash.

type liveApps struct {
	svc          *service.ApplicationService
	storage      *memory.Storage
	clock        *portmock.MockClock
	tenant       uuid.UUID
	confidential model.ApplicationProfile
	public       model.ApplicationProfile
	group        model.ApplicationGroup
}

func newLiveApps(t *testing.T) *liveApps {
	t.Helper()
	ctrl := minimock.NewController(t)
	ctx := context.Background()
	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	crypto := portmock.NewCryptoMock(ctrl)
	crypto.HashCredentialMock.Optional().Set(func(plain string) (string, error) { return "hash:" + plain, nil })

	tenant := model.Tenant{ID: uuid.New(), Name: "Acme", Domain: "acme.example.com", IsActive: true}
	require.NoError(t, storage.CreateTenant(ctx, tenant))
	w := &liveApps{svc: newAppServiceOnly(storage, storage, clock, crypto), storage: storage, clock: clock, tenant: tenant.ID}
	w.confidential = model.ApplicationProfile{ID: uuid.New(), TenantID: tenant.ID, ProfileName: "confidential", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodClientSecretBasic}
	w.public = model.ApplicationProfile{ID: uuid.New(), TenantID: tenant.ID, ProfileName: "public", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodNone}
	w.group = model.ApplicationGroup{ID: uuid.New(), TenantID: tenant.ID, GroupName: "web", IsEnabled: true, RedirectURIs: []string{"https://app.example.com/cb"}}
	require.NoError(t, storage.CreateApplicationProfile(ctx, tenant.ID, w.confidential))
	require.NoError(t, storage.CreateApplicationProfile(ctx, tenant.ID, w.public))
	require.NoError(t, storage.CreateApplicationGroup(ctx, tenant.ID, w.group))
	return w
}

// create makes an application through the service and returns it with the secret that was shown.
func (w *liveApps) create(t *testing.T, clientID string, profile model.ApplicationProfile) (*model.Application, string) {
	t.Helper()
	var shown string
	app, err := w.svc.CreateApplication(context.Background(), port.CreateApplicationCommand{
		Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: clientID, ApplicationName: "App " + clientID, ProfileID: profile.ID, GroupID: w.group.ID,
		OnDelivery: func(secret string) error { shown = secret; return nil },
	})
	require.NoError(t, err)
	return app, shown
}

func (w *liveApps) stored(t *testing.T, clientID string) *model.Application {
	t.Helper()
	app, _, _, err := w.storage.GetApplicationByClientID(context.Background(), w.tenant, clientID)
	require.NoError(t, err)
	return app
}

func TestApplicationService_CreateApplication_AConfidentialClientIsShownItsSecretOnceAndStoresOnlyTheHash(t *testing.T) {
	w := newLiveApps(t)

	app, shown := w.create(t, "billing", w.confidential)

	require.NotEmpty(t, shown)
	require.NotNil(t, app.ClientSecretHash)
	assert.Equal(t, "hash:"+shown, *app.ClientSecretHash)
	assert.True(t, app.IsEnabled)
	assert.False(t, app.IsDynamic, "a client made in the console is not a dynamic one")
	assert.Equal(t, w.clock.Now(), app.CreatedAt)
	assert.Equal(t, *app.ClientSecretHash, *w.stored(t, "billing").ClientSecretHash)
}

func TestApplicationService_CreateApplication_APublicClientHasNoSecretToShow(t *testing.T) {
	w := newLiveApps(t)

	app, shown := w.create(t, "spa", w.public)

	assert.Empty(t, shown)
	assert.Nil(t, app.ClientSecretHash)
	assert.Nil(t, w.stored(t, "spa").ClientSecretHash)
}

func TestApplicationService_CreateApplication_TwoClientsDoNotGetTheSameSecret(t *testing.T) {
	w := newLiveApps(t)

	_, first := w.create(t, "one", w.confidential)
	_, second := w.create(t, "two", w.confidential)

	assert.NotEqual(t, first, second)
	assert.GreaterOrEqual(t, len(first), 43, "32 random bytes, encoded")
}

func TestApplicationService_CreateApplication_AFailedDeliveryLeavesNoClientBehind(t *testing.T) {
	w := newLiveApps(t)

	app, err := w.svc.CreateApplication(context.Background(), port.CreateApplicationCommand{
		Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "lost", ApplicationName: "Lost", ProfileID: w.confidential.ID, GroupID: w.group.ID,
		OnDelivery: func(string) error { return errors.New("the browser went away") },
	})

	require.Error(t, err)
	assert.Nil(t, app)
	_, _, _, notFound := w.storage.GetApplicationByClientID(context.Background(), w.tenant, "lost")
	assert.ErrorIs(t, notFound, port.ErrApplicationNotFound, "a secret nobody saw must not stay valid")
}

func TestApplicationService_CreateApplication_RefusesWhatTheStorageRefuses(t *testing.T) {
	w := newLiveApps(t)
	w.create(t, "taken", w.confidential)
	create := func(clientID string, profile, group uuid.UUID) error {
		_, err := w.svc.CreateApplication(context.Background(), port.CreateApplicationCommand{
			Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: clientID, ApplicationName: "x", ProfileID: profile, GroupID: group,
			OnDelivery: func(string) error { return nil },
		})
		return err
	}

	assert.ErrorIs(t, create("taken", w.confidential.ID, w.group.ID), port.ErrAlreadyExists, "a client ID is taken once")
	assert.ErrorIs(t, create("new", uuid.New(), w.group.ID), port.ErrProfileNotFound, "a profile the tenant does not have")
	assert.ErrorIs(t, create("new", w.confidential.ID, uuid.New()), port.ErrGroupNotFound)
}

func TestApplicationService_ResetApplicationSecret_ReplacesTheStoredHashWithTheOneShown(t *testing.T) {
	w := newLiveApps(t)
	created, first := w.create(t, "billing", w.confidential)

	var shown string
	err := w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{
		Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing", OnDelivery: func(secret string) error { shown = secret; return nil },
	})

	require.NoError(t, err)
	require.NotEmpty(t, shown)
	assert.NotEqual(t, first, shown, "a new secret")
	got := w.stored(t, "billing")
	require.NotNil(t, got.ClientSecretHash)
	assert.Equal(t, "hash:"+shown, *got.ClientSecretHash, "the stored hash is the one of the secret that was shown")
	assert.NotEqual(t, *created.ClientSecretHash, *got.ClientSecretHash, "the old secret no longer opens the client")
}

func TestApplicationService_ResetApplicationSecret_AFailedDeliveryKeepsTheOldSecret(t *testing.T) {
	w := newLiveApps(t)
	created, _ := w.create(t, "billing", w.confidential)

	err := w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{
		Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing", OnDelivery: func(string) error { return errors.New("the browser went away") },
	})

	require.Error(t, err)
	assert.Equal(t, *created.ClientSecretHash, *w.stored(t, "billing").ClientSecretHash, "nobody saw the new secret, so the old one stays")
}

func TestApplicationService_ResetApplicationSecret_RefusesWhatHasNoSecretToReset(t *testing.T) {
	w := newLiveApps(t)
	w.create(t, "spa", w.public)
	deliver := func(string) error { t.Error("nothing was generated, so nothing is shown"); return nil }

	publicErr := w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "spa", OnDelivery: deliver})
	unknownErr := w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "ghost", OnDelivery: deliver})
	noCallback := w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "spa"})

	assert.ErrorContains(t, publicErr, "cannot reset secret of a public native application")
	assert.ErrorIs(t, unknownErr, port.ErrApplicationNotFound)
	assert.ErrorContains(t, noCallback, "delivery callback is required")
	assert.Nil(t, w.stored(t, "spa").ClientSecretHash)
}

func TestApplicationService_ResetApplicationSecret_OnlyInTheTenantOfTheClient(t *testing.T) {
	w := newLiveApps(t)
	w.create(t, "billing", w.confidential)
	other := model.Tenant{ID: uuid.New(), Name: "Other", Domain: "other.example.com", IsActive: true}
	require.NoError(t, w.storage.CreateTenant(context.Background(), other))

	err := w.svc.ResetApplicationSecret(context.Background(), port.ResetApplicationSecretCommand{
		Actor: actorOf(other.ID), TenantID: other.ID, ClientID: "billing", OnDelivery: func(string) error { return nil },
	})

	assert.ErrorIs(t, err, port.ErrApplicationNotFound, "the client of another tenant is not found, so its secret is not touched")
}

func TestApplicationService_ToggleApplicationStatus_SwitchesBothWaysAndStampsTheChange(t *testing.T) {
	w := newLiveApps(t)
	w.create(t, "billing", w.confidential)
	w.clock.Advance(time.Hour)

	off, err := w.svc.ToggleApplicationStatus(context.Background(), port.ToggleApplicationStatusCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing"})
	require.NoError(t, err)
	offStored := w.stored(t, "billing")
	on, err := w.svc.ToggleApplicationStatus(context.Background(), port.ToggleApplicationStatusCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing"})
	require.NoError(t, err)

	assert.False(t, off.IsEnabled)
	assert.False(t, offStored.IsEnabled, "what is stored is what was returned")
	assert.True(t, on.IsEnabled)
	assert.True(t, w.stored(t, "billing").IsEnabled)
	assert.NotNil(t, w.stored(t, "billing").ClientSecretHash, "switching a client off and on keeps its secret")
}

func TestApplicationService_ToggleApplicationStatus_RefusesAnUnknownClient(t *testing.T) {
	w := newLiveApps(t)

	_, err := w.svc.ToggleApplicationStatus(context.Background(), port.ToggleApplicationStatusCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "ghost"})

	assert.ErrorIs(t, err, port.ErrApplicationNotFound)
}

func TestApplicationService_UpdateApplication_ChangesTheNameProfileAndGroupAndKeepsTheSecret(t *testing.T) {
	w := newLiveApps(t)
	created, _ := w.create(t, "billing", w.confidential)
	other := model.ApplicationGroup{ID: uuid.New(), TenantID: w.tenant, GroupName: "mobile", IsEnabled: true}
	require.NoError(t, w.storage.CreateApplicationGroup(context.Background(), w.tenant, other))

	err := w.svc.UpdateApplication(context.Background(), port.UpdateApplicationCommand{
		Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing", ApplicationName: "Renamed", ProfileID: w.public.ID, GroupID: other.ID,
	})

	require.NoError(t, err)
	got := w.stored(t, "billing")
	assert.Equal(t, "Renamed", got.ApplicationName)
	assert.Equal(t, w.public.ID, got.ProfileID)
	assert.Equal(t, other.ID, got.GroupID)
	assert.True(t, got.IsEnabled, "a plain edit keeps it on")
	require.NotNil(t, got.ClientSecretHash)
	assert.Equal(t, *created.ClientSecretHash, *got.ClientSecretHash, "an edit does not touch the secret")
}

func TestApplicationService_UpdateApplication_RefusesWhatTheStorageRefuses(t *testing.T) {
	w := newLiveApps(t)
	w.create(t, "billing", w.confidential)
	update := func(clientID string, profile, group uuid.UUID) error {
		return w.svc.UpdateApplication(context.Background(), port.UpdateApplicationCommand{
			Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: clientID, ApplicationName: "x", ProfileID: profile, GroupID: group,
		})
	}

	assert.ErrorIs(t, update("ghost", w.confidential.ID, w.group.ID), port.ErrApplicationNotFound)
	assert.ErrorIs(t, update("billing", uuid.New(), w.group.ID), port.ErrProfileNotFound)
	assert.ErrorIs(t, update("billing", w.confidential.ID, uuid.New()), port.ErrGroupNotFound)
	assert.Equal(t, w.confidential.ID, w.stored(t, "billing").ProfileID, "a refused edit changes nothing")
}

func TestApplicationService_DeleteApplication_RemovesItAndRefusesWhatIsNotThere(t *testing.T) {
	w := newLiveApps(t)
	w.create(t, "billing", w.confidential)

	require.NoError(t, w.svc.DeleteApplication(context.Background(), port.DeleteApplicationCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing"}))

	_, _, _, gone := w.storage.GetApplicationByClientID(context.Background(), w.tenant, "billing")
	assert.ErrorIs(t, gone, port.ErrApplicationNotFound)
	assert.ErrorIs(t, w.svc.DeleteApplication(context.Background(), port.DeleteApplicationCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "billing"}), port.ErrApplicationNotFound, "twice")
}

func TestApplicationService_TheSystemApplicationsAreReadOnlyEvenForTheRealStorage(t *testing.T) {
	w := newLiveApps(t)
	system := model.Application{ID: uuid.New(), TenantID: w.tenant, ProfileID: w.confidential.ID, GroupID: w.group.ID, ClientID: "console", ApplicationName: "Console", IsEnabled: true, IsSystem: true}
	require.NoError(t, w.storage.CreateApplication(context.Background(), w.tenant, system))

	assert.ErrorIs(t, w.svc.DeleteApplication(context.Background(), port.DeleteApplicationCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "console"}), port.ErrSystemManaged)
	_, toggle := w.svc.ToggleApplicationStatus(context.Background(), port.ToggleApplicationStatusCommand{Actor: actorOf(w.tenant), TenantID: w.tenant, ClientID: "console"})
	assert.ErrorIs(t, toggle, port.ErrSystemManaged)
	assert.NoError(t, func() error {
		_, _, _, err := w.storage.GetApplicationByClientID(context.Background(), w.tenant, "console")
		return err
	}(), "it is still there")
}
