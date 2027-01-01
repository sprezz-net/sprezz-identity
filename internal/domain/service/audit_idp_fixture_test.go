package service_test

import (
	"context"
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

// idpEvents is the provider service over the real in-memory store, so that what a change wrote, what the events say and what
// became of the grants of the users can be read back from one place. The events of the transactions are in the store, as in the
// database, and are gone when a transaction is rolled back; the events that were published are in events.
type idpEvents struct {
	svc     *service.IdentityProviderService
	storage *memory.Storage
	events  *tenantEvents
	tenant  model.Tenant
	actor   port.AdminActor
	oidc    model.IdentityProvider
}

func newIDPEvents(t *testing.T) *idpEvents {
	t.Helper()
	ctx := context.Background()
	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	tenant := model.Tenant{ID: uuid.New(), Name: "Acme", Domain: "acme.example.com", IsActive: true}
	require.NoError(t, storage.CreateTenant(ctx, tenant))
	partitions, err := storage.GetPartitions(ctx, tenant.ID)
	require.NoError(t, err)
	require.NotEmpty(t, partitions)

	events := &tenantEvents{}
	w := &idpEvents{
		svc:     service.NewIdentityProviderService(storage, storage, portmock.NewCryptoMock(minimock.NewController(t)), clock, nil).WithEvent(events),
		storage: storage, events: events, tenant: tenant, actor: actorOf(tenant.ID),
	}
	w.oidc = storedOIDC()
	w.oidc.TenantID, w.oidc.PartitionID = tenant.ID, partitions[0].ID
	require.NoError(t, storage.CreateIdentityProvider(ctx, tenant.ID, w.oidc))
	return w
}

func (w *idpEvents) trail(t *testing.T, kind model.AuditEventType) []port.AuditEvent {
	t.Helper()
	out, err := w.storage.ListAuditEvents(context.Background(), port.AuditQuery{TenantID: w.tenant.ID, Type: kind})
	require.NoError(t, err)
	return out
}

func (w *idpEvents) patch(fill port.PatchIdentityProviderCommand) error {
	fill.Actor, fill.TenantID, fill.ID = w.actor, w.tenant.ID, w.oidc.ID
	return w.svc.PatchIdentityProvider(context.Background(), fill)
}

// failAudit takes the audit trail down: from here on a change that must be recorded is refused.
func (w *idpEvents) failAudit(t *testing.T, clock port.Clock) {
	t.Helper()
	w.svc = service.NewIdentityProviderService(auditDownStorage{w.storage}, w.storage, portmock.NewCryptoMock(minimock.NewController(t)), clock, nil).WithEvent(w.events)
}

// grant leaves a refresh token and an authorization code behind, as a sign-in through the provider does.
func (w *idpEvents) grant(t *testing.T, provider uuid.UUID, user string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, w.storage.SaveRefreshToken(ctx, model.RefreshToken{TokenID: "rt-" + user + provider.String(), TenantID: w.tenant.ID, Subject: user, IdentityProviderID: provider}))
	require.NoError(t, w.storage.SaveAuthSession(ctx, model.AuthorizationCodeSession{Code: "code-" + user + provider.String(), TenantID: w.tenant.ID, Subject: user, IdentityProviderID: provider}))
}

func (w *idpEvents) hasGrant(provider uuid.UUID, user string) bool {
	_, err := w.storage.GetRefreshToken(context.Background(), "rt-"+user+provider.String())
	return err == nil
}
