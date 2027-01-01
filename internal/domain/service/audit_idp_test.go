package service_test

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The client secret of a provider is in no field of any event: the event says that the credentials changed.
func noSecretIn(t *testing.T, e port.AuditEvent, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		assert.NotContains(t, e.Reason, secret)
		for k, v := range e.Details {
			assert.NotContains(t, v, secret, "detail %s", k)
		}
		for _, c := range e.Changes {
			assert.NotContains(t, c.Old+c.New, secret, "change %s", c.Attribute)
		}
	}
}

// A provider that is made is a new way in. It is written in the transaction with its event, which says where it points and which
// client it uses, and never the secret of the client.
func TestIdentityProviderEvents_ANewProviderIsRecordedAndItsSecretIsNot(t *testing.T) {
	w := newIDPEvents(t)
	provider := storedOIDC()
	provider.ID, provider.Alias, provider.Config.ClientSecret = uuid.Nil, "partner", "the-partner-secret-123"
	provider.PartitionID = w.oidc.PartitionID

	created, err := w.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: w.actor, TenantID: w.tenant.ID, Provider: provider})

	require.NoError(t, err)
	stored := w.trail(t, model.IdentityProviderCreatedEvent)
	require.Len(t, stored, 1, "written in the transaction of the change")
	assert.Equal(t, created.ID.String(), stored[0].Target.ID)
	assert.Equal(t, "partner", stored[0].Details["alias"])
	assert.Equal(t, provider.Config.ClientID, stored[0].Details["client_id"])
	noSecretIn(t, stored[0], "the-partner-secret-123", "s3cret")
}

// A provider whose record cannot be kept is not created: a way in is not opened without a record of it.
func TestIdentityProviderEvents_AProviderIsNotCreatedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newIDPEvents(t)
	w.failAudit(t, portmock.NewMockClock(time.Now()))
	provider := storedOIDC()
	provider.ID, provider.Alias, provider.PartitionID = uuid.Nil, "partner", w.oidc.PartitionID

	_, err := w.svc.CreateIdentityProvider(context.Background(), port.CreateIdentityProviderCommand{Actor: w.actor, TenantID: w.tenant.ID, Provider: provider})

	require.ErrorIs(t, err, errAuditTrailDown)
	providers, listErr := w.storage.GetIdentityProviders(context.Background(), w.tenant.ID)
	require.NoError(t, listErr)
	for _, p := range providers {
		assert.NotEqual(t, "partner", p.Alias, "the provider is not there")
	}
	assert.Empty(t, w.events.published)
}

// A new client is written with its event, which lists the old and the new client id.
func TestIdentityProviderEvents_ANewClientIsRecordedInTheTransaction(t *testing.T) {
	w := newIDPEvents(t)

	require.NoError(t, w.patch(port.PatchIdentityProviderCommand{Section: port.IDPSectionCredentials, ClientID: "someone-elses"}))

	stored := w.trail(t, model.IdentityProviderUpdatedEvent)
	require.Len(t, stored, 1)
	assert.Equal(t, []model.AttributeChange{{Attribute: "client_id", Old: "sprezz", New: "someone-elses"}}, stored[0].Changes)
}

// A new secret is recorded as "the credentials changed", without either value, in the transaction with the change.
func TestIdentityProviderEvents_ANewSecretIsRecordedAsChangedAndNeverShown(t *testing.T) {
	w := newIDPEvents(t)

	require.NoError(t, w.patch(port.PatchIdentityProviderCommand{Section: port.IDPSectionCredentials, ClientID: w.oidc.Config.ClientID, ClientSecret: "a-brand-new-secret-456"}))

	stored := w.trail(t, model.IdentityProviderUpdatedEvent)
	require.Len(t, stored, 1)
	require.Len(t, stored[0].Changes, 1)
	assert.Equal(t, "client_credentials", stored[0].Changes[0].Attribute)
	assert.True(t, stored[0].Changes[0].Redacted, "the values are not kept")
	noSecretIn(t, stored[0], "a-brand-new-secret-456", "s3cret")
}

func TestIdentityProviderEvents_ACredentialChangeIsRefusedWhenItsRecordCannotBeKept(t *testing.T) {
	w := newIDPEvents(t)
	w.failAudit(t, portmock.NewMockClock(time.Now()))

	err := w.patch(port.PatchIdentityProviderCommand{Section: port.IDPSectionCredentials, ClientID: "someone-elses", ClientSecret: "another-secret-789"})

	require.ErrorIs(t, err, errAuditTrailDown)
	stored, getErr := w.storage.GetIdentityProviderByUUID(context.Background(), w.tenant.ID, w.oidc.ID)
	require.NoError(t, getErr)
	assert.Equal(t, w.oidc.Config.ClientID, stored.Config.ClientID, "the client is the one it was")
	assert.Equal(t, w.oidc.Config.ClientSecret, stored.Config.ClientSecret, "and so is its secret")
}
