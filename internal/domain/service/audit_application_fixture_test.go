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
	"github.com/stretchr/testify/require"
)

// appEvents is the application service over the real in-memory store, so that what a change wrote and what the events say can be read
// back from the same place: the events of the transactions are in the store, as in the database, and are gone when the transaction
// is rolled back; the events that were published are in events.
type appEvents struct {
	svc      *service.ApplicationService
	storage  *memory.Storage
	events   *tenantEvents
	tenant   model.Tenant
	actor    port.AdminActor
	profile  model.ApplicationProfile
	public   model.ApplicationProfile
	group    model.ApplicationGroup
	sso      model.IdentityProvider
	delivery []string
	clock    *portmock.MockClock
	crypto   *portmock.CryptoMock
}

func newAppEvents(t *testing.T) *appEvents {
	t.Helper()
	ctx := context.Background()
	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	crypto := portmock.NewCryptoMock(minimock.NewController(t))
	crypto.HashCredentialMock.Optional().Set(func(plain string) (string, error) { return "hash:" + plain, nil })

	tenant := model.Tenant{ID: uuid.New(), Name: "Acme", Domain: "acme.example.com", IsActive: true}
	require.NoError(t, storage.CreateTenant(ctx, tenant))
	events := &tenantEvents{}
	w := &appEvents{
		svc: service.NewApplicationService(storage, storage, clock, crypto).WithEvent(events), storage: storage, events: events,
		tenant: tenant, actor: actorOf(tenant.ID), clock: clock, crypto: crypto,
	}
	w.profile = model.ApplicationProfile{ID: uuid.New(), TenantID: tenant.ID, ProfileName: "confidential", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodClientSecretBasic,
		GrantTypes: []model.GrantType{model.GrantTypeAuthorizationCode}, ResponseTypes: []model.ResponseType{model.ResponseTypeCode}, SigningAlgorithm: model.AlgRS256,
		AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour}
	w.public = model.ApplicationProfile{ID: uuid.New(), TenantID: tenant.ID, ProfileName: "public", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodNone}
	partitions, err := storage.GetPartitions(ctx, tenant.ID)
	require.NoError(t, err)
	require.NotEmpty(t, partitions)
	w.sso = model.IdentityProvider{ID: uuid.New(), TenantID: tenant.ID, PartitionID: partitions[0].ID, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "sso", Name: "SSO"}
	require.NoError(t, storage.CreateIdentityProvider(ctx, tenant.ID, w.sso))
	w.group = model.ApplicationGroup{ID: uuid.New(), TenantID: tenant.ID, GroupName: "web", IsEnabled: true, RedirectURI: "https://app.example.com/cb", AllowedIDPIDs: []uuid.UUID{w.sso.ID},
		RedirectURIs: []string{"https://app.example.com/cb"}, PostLogoutRedirectURIs: []string{"https://app.example.com/bye"}, AllowedScopes: []string{"openid"}, DefaultScopes: []string{"openid"}}
	require.NoError(t, storage.CreateApplicationProfile(ctx, tenant.ID, w.profile))
	require.NoError(t, storage.CreateApplicationProfile(ctx, tenant.ID, w.public))
	require.NoError(t, storage.CreateApplicationGroup(ctx, tenant.ID, w.group))
	return w
}

// create makes an application through the service, the secret it was shown goes to delivery, and the events of the creation are
// cleared so that a test looks only at what it did itself.
func (w *appEvents) create(t *testing.T, clientID string, profile model.ApplicationProfile) *model.Application {
	t.Helper()
	app, err := w.svc.CreateApplication(context.Background(), port.CreateApplicationCommand{
		Actor: w.actor, TenantID: w.tenant.ID, ClientID: clientID, ApplicationName: "App " + clientID, ProfileID: profile.ID, GroupID: w.group.ID,
		OnDelivery: func(secret string) error { w.delivery = append(w.delivery, secret); return nil },
	})
	require.NoError(t, err)
	return app
}

// trail is what the store holds of the audit trail of the tenant, newest first.
func (w *appEvents) trail(t *testing.T) []port.AuditEvent {
	t.Helper()
	out, err := w.storage.ListAuditEvents(context.Background(), port.AuditQuery{TenantID: w.tenant.ID})
	require.NoError(t, err)
	return out
}

// trailOf is the events of one type in the store.
func (w *appEvents) trailOf(t *testing.T, kind model.AuditEventType) []port.AuditEvent {
	t.Helper()
	var out []port.AuditEvent
	for _, e := range w.trail(t) {
		if e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

// auditDownStorage is a storage whose transactions cannot keep audit events, like one whose trail is down: what the function of a
// transaction is handed is the storage of the transaction, with an audit store that refuses.
type auditDownStorage struct{ *memory.Storage }

func (s auditDownStorage) InTransaction(ctx context.Context, fn func(port.Storage) error) error {
	return s.Storage.InTransaction(ctx, func(tx port.Storage) error {
		return fn(auditDownTx{tx.(*memory.Storage)})
	})
}

// auditDownTx keeps everything the memory storage does (it is an admin storage too) and refuses to append an audit event.
type auditDownTx struct{ *memory.Storage }

func (auditDownTx) AppendAuditEvent(context.Context, port.AuditEvent) error {
	return errAuditTrailDown
}

var errAuditTrailDown = errors.New("the audit trail is down")

// failAudit takes the audit trail down: from here on a change that must be recorded is refused.
func (w *appEvents) failAudit() {
	w.svc = service.NewApplicationService(auditDownStorage{w.storage}, w.storage, w.clock, w.crypto).WithEvent(w.events)
}

// storedApp is the application as the store has it.
func (w *appEvents) storedApp(t *testing.T, clientID string) *model.Application {
	t.Helper()
	app, _, _, err := w.storage.GetApplicationByClientID(context.Background(), w.tenant.ID, clientID)
	require.NoError(t, err)
	return app
}
