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

type tenantFixture struct {
	svc     *service.AdminTenantService
	storage *portmock.StorageMock
	admin   *portmock.AdminStorageMock
	tenants *portmock.TenantUseCaseMock
	system  model.Tenant
	acme    model.Tenant
	globex  model.Tenant
	// events is what the changes wrote to the audit store of the transaction, and published after it.
	events *tenantEvents
}

// tenantEvents is the audit store of the fixture: what the transaction wrote, and what the publisher was given.
type tenantEvents struct {
	stored    []port.AuditEvent
	published []port.AuditEvent
	storeErr  error
	// revoked is the users whose access was ended (sessions, refresh tokens, codes), in order.
	revoked []uuid.UUID
}

func (e *tenantEvents) Publish(_ context.Context, ev port.AuditEvent) error {
	e.published = append(e.published, ev)
	return nil
}

func newTenantFixture(t *testing.T) *tenantFixture {
	t.Helper()
	mc := minimock.NewController(t)
	f := &tenantFixture{
		storage: portmock.NewStorageMock(mc),
		admin:   portmock.NewAdminStorageMock(mc),
		tenants: portmock.NewTenantUseCaseMock(mc),
		system:  model.Tenant{ID: uuid.New(), Name: "Administrative Tenant", Domain: "admin.example.com", IsSystem: true, IsActive: true, Scheme: "https"},
		acme:    model.Tenant{ID: uuid.New(), Name: "Acme", Domain: "acme.example.com", IsActive: true, Scheme: "https"},
		globex:  model.Tenant{ID: uuid.New(), Name: "Globex", Domain: "globex.example.com", IsActive: true, Scheme: "https"},
	}
	f.acme.Config = model.TenantConfig{
		PredefinedScopes: []string{"openid", "profile"}, PredefinedAudiences: []string{"https://api.acme.example"},
		DefaultRedirectURI: "https://acme.example.com/cb", RedirectWhitelist: []string{"https://acme.example.com/cb"},
		AllowSignup: true, DefaultAAL: 2, ACREssential: true, EncryptedAdminSecret: "sealed",
		ACRToLevels: map[string]model.Levels{"gold": {AAL: 3}},
	}
	f.events = &tenantEvents{}
	f.svc = service.NewAdminTenantService(f.storage, f.admin, portmock.NewMockClock(time.Now()), f.tenants).WithEvent(f.events)
	f.resolveByID()
	f.runTransactions()
	f.admin.GetAllTenantUsageMock.Optional().Return([]model.TenantUsage{{TenantID: f.acme.ID, Users: 5, Applications: 2}}, nil)
	return f
}

// txRepo is the storage that a transaction of the fixture hands to its function: the storage of the fixture, as an admin storage
// and as an audit store, so that what the function writes is what the test reads.
type txRepo struct {
	*portmock.StorageMock
	*portmock.AdminStorageMock
	events *tenantEvents
}

func (r txRepo) AppendAuditEvent(_ context.Context, ev port.AuditEvent) error {
	if r.events.storeErr != nil {
		return r.events.storeErr
	}
	r.events.stored = append(r.events.stored, ev)
	return nil
}

func (r txRepo) ListAuditEvents(context.Context, port.AuditQuery) ([]port.AuditEvent, error) {
	return nil, nil
}

// runTransactions lets the transactions of the service run their function. A function that fails has its events dropped, as a
// transaction that is rolled back drops what it wrote.
func (f *tenantFixture) runTransactions() {
	f.storage.InTransactionMock.Optional().Set(func(_ context.Context, fn func(port.Storage) error) error {
		before := len(f.events.stored)
		if err := fn(txRepo{f.storage, f.admin, f.events}); err != nil {
			f.events.stored = f.events.stored[:before]
			return err
		}
		return nil
	})
}

// actorOf is a person of the tenant, as the console makes one from its session: an administrator of that tenant.
func (f *tenantFixture) actorOf(t model.Tenant) port.AdminActor {
	return port.UserActor(t.ID, uuid.New(), "local")
}

func (f *tenantFixture) all() []model.Tenant {
	return []model.Tenant{f.system, f.acme, f.globex}
}

func (f *tenantFixture) resolveByID() {
	f.storage.ResolveTenantByUUIDMock.Optional().Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		for _, t := range f.all() {
			if t.ID == id {
				clone := t
				return &clone, nil
			}
		}
		return nil, port.ErrTenantNotFound
	})
}

// captureSave records the tenant written by CreateTenant and fails when nothing may be written.
func (f *tenantFixture) captureSave() *model.Tenant {
	saved := &model.Tenant{}
	f.admin.CreateTenantMock.Optional().Set(func(ctx context.Context, t model.Tenant) error {
		*saved = t
		return nil
	})
	return saved
}

func (f *tenantFixture) forbidSave(t *testing.T) {
	t.Helper()
	f.admin.CreateTenantMock.Optional().Set(func(ctx context.Context, tenant model.Tenant) error {
		t.Error("this change must not be written")
		return nil
	})
}

func TestListTenants_SystemSeesEveryoneOthersSeeOnlyThemselves(t *testing.T) {
	f := newTenantFixture(t)
	f.admin.GetAllTenantsMock.Return(f.all(), nil)

	all, err := f.svc.ListTenants(context.Background(), f.system.ID)
	require.NoError(t, err)
	names := []string{}
	for _, d := range all {
		names = append(names, d.Tenant.Name)
	}
	assert.Equal(t, []string{"Acme", "Administrative Tenant", "Globex"}, names, "sorted by name")
	assert.Equal(t, 5, all[0].Usage.Users, "usage is attached to the right tenant")

	own, err := f.svc.ListTenants(context.Background(), f.acme.ID)
	require.NoError(t, err)
	require.Len(t, own, 1)
	assert.Equal(t, f.acme.ID, own[0].Tenant.ID)
}

func TestGetTenant_NonSystemTenantsCannotReadOthers(t *testing.T) {
	f := newTenantFixture(t)

	_, err := f.svc.GetTenant(context.Background(), f.acme.ID, f.globex.ID)
	assert.ErrorIs(t, err, port.ErrForbidden)

	_, err = f.svc.GetTenant(context.Background(), f.acme.ID, uuid.New())
	assert.ErrorIs(t, err, port.ErrForbidden, "an unknown ID looks the same as a foreign one, so IDs cannot be probed")

	own, err := f.svc.GetTenant(context.Background(), f.acme.ID, f.acme.ID)
	require.NoError(t, err)
	assert.Equal(t, 2, own.Usage.Applications)

	other, err := f.svc.GetTenant(context.Background(), f.system.ID, f.globex.ID)
	require.NoError(t, err)
	assert.Equal(t, "Globex", other.Tenant.Name)

	_, err = f.svc.GetTenant(context.Background(), f.system.ID, uuid.New())
	assert.ErrorIs(t, err, port.ErrTenantNotFound, "the system tenant gets an honest not-found")
}

func TestDeleteTenant_OnlyTheSystemTenantMayDelete(t *testing.T) {
	f := newTenantFixture(t)
	f.tenants.DeleteTenantMock.Optional().Set(func(ctx context.Context, cmd port.DeleteTenantCommand) error {
		assert.Equal(t, f.system.ID, cmd.Actor.TenantID)
		return nil
	})

	err := f.svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{TenantID: f.globex.ID, Actor: f.actorOf(f.acme), Confirmation: f.globex.Domain})
	assert.ErrorIs(t, err, port.ErrForbidden, "a customer tenant cannot delete another tenant")

	require.NoError(t, f.svc.DeleteTenant(context.Background(), port.DeleteTenantCommand{TenantID: f.globex.ID, Actor: f.actorOf(f.system), Confirmation: f.globex.Domain}))
}

func TestCreateTenant_OnlyTheSystemTenantMayCreate(t *testing.T) {
	f := newTenantFixture(t)
	f.storage.ResolveTenantByDomainMock.Return(nil, port.ErrTenantNotFound)
	var got port.CreateTenantCommand
	f.tenants.CreateTenantMock.Set(func(ctx context.Context, cmd port.CreateTenantCommand) (*model.Tenant, error) {
		got = cmd
		return &model.Tenant{ID: uuid.New(), Name: cmd.TenantName, Domain: cmd.DomainName, IsActive: true}, nil
	})

	_, err := f.svc.CreateTenant(context.Background(), port.CreateTenantFromConsoleCommand{Actor: f.actorOf(f.acme), Name: "Evil", Domain: "evil.example.com"})
	assert.ErrorIs(t, err, port.ErrForbidden)

	_, err = f.svc.CreateTenant(context.Background(), port.CreateTenantFromConsoleCommand{Actor: f.actorOf(f.system), Name: " New Co ", Domain: " NEW.Example.com "})
	require.NoError(t, err)
	assert.Equal(t, "New Co", got.TenantName, "input is trimmed")
	assert.Equal(t, "new.example.com", got.DomainName, "the domain is normalized to lower case")
}

func TestCreateTenant_ValidationAndDuplicateDomain(t *testing.T) {
	f := newTenantFixture(t)
	f.tenants.CreateTenantMock.Optional().Set(func(ctx context.Context, cmd port.CreateTenantCommand) (*model.Tenant, error) {
		t.Error("an invalid tenant must not be created")
		return nil, nil
	})

	_, err := f.svc.CreateTenant(context.Background(), port.CreateTenantFromConsoleCommand{Actor: f.actorOf(f.system), Name: "", Domain: "https://x.example.com"})
	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields, "name")
	assert.Contains(t, verr.Fields, "domain")

	f.storage.ResolveTenantByDomainMock.Return(&f.acme, nil)
	_, err = f.svc.CreateTenant(context.Background(), port.CreateTenantFromConsoleCommand{Actor: f.actorOf(f.system), Name: "Dup", Domain: "acme.example.com"})
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields["domain"], "already uses")
}

func (f *tenantFixture) status(target model.Tenant, acting model.Tenant, active bool) error {
	return f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: target.ID, Actor: f.actorOf(acting), Section: port.TenantSectionStatus, Active: active,
	})
}

func TestStatus_DeactivationSavesAndEndsEverySession(t *testing.T) {
	f := newTenantFixture(t)
	saved := f.captureSave()
	var purged uuid.UUID
	f.storage.PurgeTenantSessionsAndTokensMock.Set(func(ctx context.Context, id uuid.UUID) error {
		purged = id
		return nil
	})

	require.NoError(t, f.status(f.acme, f.system, false))

	assert.False(t, saved.IsActive)
	assert.Equal(t, f.acme.ID, saved.ID)
	assert.Equal(t, 2, saved.Config.DefaultAAL, "the rest of the tenant is carried over unchanged")
	assert.Equal(t, "sealed", saved.Config.EncryptedAdminSecret)
	assert.Equal(t, f.acme.ID, purged, "live sessions and refresh tokens end now, not when they expire")
}

func TestStatus_ReactivationRestoresNothing(t *testing.T) {
	f := newTenantFixture(t)
	f.acme.IsActive = false
	saved := f.captureSave()
	f.storage.PurgeTenantSessionsAndTokensMock.Optional().Set(func(ctx context.Context, id uuid.UUID) error {
		t.Error("reactivating must not purge anything")
		return nil
	})

	require.NoError(t, f.status(f.acme, f.system, true))
	assert.True(t, saved.IsActive)
}

func TestStatus_NoChangeIsANoOp(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)
	f.storage.PurgeTenantSessionsAndTokensMock.Optional().Set(func(ctx context.Context, id uuid.UUID) error {
		t.Error("nothing changed, so nothing is purged")
		return nil
	})

	require.NoError(t, f.status(f.acme, f.system, true), "already active")
}

func TestStatus_OnlyTheAdministrativeTenantMayChangeIt(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)

	assert.ErrorIs(t, f.status(f.acme, f.acme, false), port.ErrForbidden, "a tenant cannot switch itself off")
	assert.ErrorIs(t, f.status(f.globex, f.acme, false), port.ErrForbidden, "a customer cannot switch another tenant off")
}

func TestStatus_TheAdministrativeTenantCanNeverBeDeactivated(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)

	assert.ErrorIs(t, f.status(f.system, f.system, false), port.ErrSystemManaged)

	other := f.globex
	other.IsSystem = true
	f.globex = other
	assert.ErrorIs(t, f.status(f.globex, f.system, false), port.ErrSystemManaged, "no system tenant can be switched off")
}

// The status, the ending of the sessions and the record are one transaction, so a tenant that is recorded as off has no session
// left, and a failure of any step leaves the tenant as it was and the trail without a record of a change that did not happen.
func TestStatus_APurgeFailureUndoesTheChangeAndLeavesNoRecord(t *testing.T) {
	f := newTenantFixture(t)
	f.captureSave()
	f.storage.PurgeTenantSessionsAndTokensMock.Return(errors.New("connection reset"))

	err := f.status(f.acme, f.system, false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ending its sessions failed")
	assert.Empty(t, f.events.stored, "the event of a change that was rolled back is not left behind")
	assert.Empty(t, f.events.published)
}

func TestStatus_AnInactiveActingTenantHasNoConsole(t *testing.T) {
	f := newTenantFixture(t)
	f.system.IsActive = false
	f.forbidSave(t)

	assert.ErrorIs(t, f.status(f.acme, f.system, false), port.ErrTenantInactive)

	_, err := f.svc.ListTenants(context.Background(), f.system.ID)
	assert.ErrorIs(t, err, port.ErrTenantInactive)
}
