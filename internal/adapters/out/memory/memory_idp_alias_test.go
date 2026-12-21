package memory

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func provider(tenantID uuid.UUID, alias, idpType string, partition int64) model.IdentityProvider {
	return model.IdentityProvider{ID: uuid.New(), TenantID: tenantID, Alias: alias, IDPType: idpType, PartitionID: partition, Enabled: true}
}

func TestGetIdentityProviderByAlias_FindsTheProviderOfTheTenant(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	admin := provider(tenantID, model.AdminSSOAliasName, model.OpenIDConnectIDPType, 3)
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, admin))
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, provider(tenantID, "corp", model.OpenIDConnectIDPType, 1)))

	got, err := s.GetIdentityProviderByAlias(ctx, tenantID, model.AdminSSOAliasName)

	require.NoError(t, err)
	assert.Equal(t, admin.ID, got.ID)
	assert.Equal(t, int64(3), got.PartitionID)
}

func TestGetIdentityProviderByAlias_AMissIsAnErrorNeverANilProvider(t *testing.T) {
	s := NewStorage("production")
	tenantID := uuid.New()

	got, err := s.GetIdentityProviderByAlias(context.Background(), tenantID, "nope")

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
	assert.Nil(t, got)
}

func TestGetIdentityProviderByAlias_NeverCrossesTenants(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()
	require.NoError(t, s.CreateIdentityProvider(ctx, a, provider(a, "shared-name", model.OpenIDConnectIDPType, 1)))

	_, err := s.GetIdentityProviderByAlias(ctx, b, "shared-name")

	require.ErrorIs(t, err, port.ErrIdentityProviderNotFound)
}

func TestGetIdentityProviderByAlias_ReturnsACopy(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, provider(tenantID, "corp", model.OpenIDConnectIDPType, 1)))

	first, _ := s.GetIdentityProviderByAlias(ctx, tenantID, "corp")
	first.Enabled = false
	second, _ := s.GetIdentityProviderByAlias(ctx, tenantID, "corp")

	assert.True(t, second.Enabled, "changing a result must not change the store")
}

// The store enforces the same tenant-wide alias key as the database.
func TestCreateIdentityProvider_AliasIsUniqueInTheTenant(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID, other := uuid.New(), uuid.New()
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, provider(tenantID, "corp", model.OpenIDConnectIDPType, 1)))

	for name, clash := range map[string]model.IdentityProvider{
		"another type":      provider(tenantID, "corp", model.UsernamePasswordIDPType, 1),
		"another partition": provider(tenantID, "corp", model.OpenIDConnectIDPType, 2),
		"both":              provider(tenantID, "corp", model.UsernamePasswordIDPType, 2),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, s.CreateIdentityProvider(ctx, tenantID, clash), port.ErrAliasAlreadyExists)
		})
	}

	require.NoError(t, s.CreateIdentityProvider(ctx, other, provider(other, "corp", model.OpenIDConnectIDPType, 1)), "another tenant may use the alias")
}

func TestCreateIdentityProvider_SavingTheSameProviderAgainIsAnUpdate(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	p := provider(tenantID, "corp", model.OpenIDConnectIDPType, 1)
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, p))

	p.Name = "Renamed"
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, p), "the same id keeps its alias")

	// The SQL upsert resolves a provider by (tenant, partition, type, alias), so a new id for the same key replaces it.
	replacement := provider(tenantID, "corp", model.OpenIDConnectIDPType, 1)
	require.NoError(t, s.CreateIdentityProvider(ctx, tenantID, replacement))
}

// ---- federated sessions: the upstream tokens of an SSO session ----

func fedSession(tenantID uuid.UUID, partition int64, sessionID string) model.FederatedSession {
	return model.FederatedSession{
		ID: uuid.New(), TenantUUID: tenantID, PartitionID: partition, SessionID: sessionID, IdentityProviderID: uuid.New(),
		UpstreamSubject: "sub-1", UpstreamIDToken: "idt", ExpiresAt: time.Now().Add(time.Hour),
	}
}

func TestFederatedSession_RoundTripsByTheSSOSessionItBelongsTo(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	saved := fedSession(tenantID, 7, "session-1")
	require.NoError(t, s.SaveFederatedSession(ctx, saved))

	got, err := s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "session-1")

	require.NoError(t, err)
	assert.Equal(t, "idt", got.UpstreamIDToken)
	assert.Equal(t, saved.IdentityProviderID, got.IdentityProviderID)
}

func TestFederatedSession_AMissIsAnErrorNeverANilSession(t *testing.T) {
	s := NewStorage("production")

	got, err := s.GetFederatedSessionByLocalSessionID(context.Background(), uuid.New(), 7, "nope")

	require.ErrorIs(t, err, port.ErrSessionNotFound)
	assert.Nil(t, got)
}

func TestFederatedSession_NeverCrossesTenantsOrPartitions(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()
	require.NoError(t, s.SaveFederatedSession(ctx, fedSession(a, 7, "session-1")))

	_, err := s.GetFederatedSessionByLocalSessionID(ctx, b, 7, "session-1")
	require.ErrorIs(t, err, port.ErrSessionNotFound, "another tenant")
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, a, 8, "session-1")
	require.ErrorIs(t, err, port.ErrSessionNotFound, "another partition")
}

func TestFederatedSession_DeleteRemovesOnlyThatSession(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	require.NoError(t, s.SaveFederatedSession(ctx, fedSession(tenantID, 7, "one")))
	require.NoError(t, s.SaveFederatedSession(ctx, fedSession(tenantID, 7, "two")))

	require.NoError(t, s.DeleteFederatedSession(ctx, tenantID, 7, "one"))

	_, err := s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "one")
	require.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "two")
	require.NoError(t, err)
	require.NoError(t, s.DeleteFederatedSession(ctx, tenantID, 7, "unknown"), "deleting an unknown session is not an error")
}

func TestFederatedSession_FindByUpstreamSubjectAndPrune(t *testing.T) {
	s := NewStorage("production")
	ctx := context.Background()
	tenantID := uuid.New()
	live := fedSession(tenantID, 7, "live")
	expired := fedSession(tenantID, 7, "expired")
	expired.UpstreamSubject = "sub-2"
	expired.IdentityProviderID = live.IdentityProviderID
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	require.NoError(t, s.SaveFederatedSession(ctx, live))
	require.NoError(t, s.SaveFederatedSession(ctx, expired))

	found, err := s.FindFederatedSessionByUpstreamSubject(ctx, tenantID, live.IdentityProviderID, "sub-1")
	require.NoError(t, err)
	assert.Equal(t, "live", found.SessionID)
	_, err = s.FindFederatedSessionByUpstreamSubject(ctx, tenantID, live.IdentityProviderID, "nobody")
	require.ErrorIs(t, err, port.ErrSessionNotFound)

	removed, err := s.PruneExpiredFederatedSessions(ctx, time.Now())

	require.NoError(t, err)
	assert.Equal(t, int64(1), removed)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "expired")
	require.ErrorIs(t, err, port.ErrSessionNotFound)
	_, err = s.GetFederatedSessionByLocalSessionID(ctx, tenantID, 7, "live")
	require.NoError(t, err)
}
