package postgres

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// require_pkce survives every path a profile takes through the database
// =============================================================================

// Five hand-written statements read or write a profile, so each is checked for the column: a missed one would silently
// return false, which is the unsafe value.
func TestIntegration_RequirePKCEIsStoredAndReadBackOnEveryPath(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "pkce.example.com", false)
	profile := testProfileRow(tn.id, "spa", false)
	profile.RequirePKCE = true
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))

	byID, err := s.GetApplicationProfileByID(ctx, tn.id, profile.ID)
	require.NoError(t, err)
	byName, err := s.GetProfileByName(ctx, tn.id, "spa")
	require.NoError(t, err)
	list, err := s.GetApplicationProfiles(ctx, tn.id)
	require.NoError(t, err)

	assert.True(t, byID.RequirePKCE, "GetApplicationProfileByID")
	assert.True(t, byName.RequirePKCE, "GetProfileByName")
	require.Len(t, list, 1)
	assert.True(t, list[0].RequirePKCE, "GetApplicationProfiles")
}

func TestIntegration_RequirePKCECanBeSwitchedOffAndOnByAnUpdate(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "pkce-update.example.com", false)
	profile := testProfileRow(tn.id, "web", false)
	profile.RequirePKCE = true
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))

	profile.RequirePKCE = false
	require.NoError(t, s.UpdateApplicationProfile(ctx, tn.id, profile))
	off, err := s.GetApplicationProfileByID(ctx, tn.id, profile.ID)
	require.NoError(t, err)

	profile.RequirePKCE = true
	require.NoError(t, s.UpdateApplicationProfile(ctx, tn.id, profile))
	on, err := s.GetApplicationProfileByID(ctx, tn.id, profile.ID)
	require.NoError(t, err)

	assert.False(t, off.RequirePKCE)
	assert.True(t, on.RequirePKCE)
}

// The application path (what the token and authorize endpoints read) carries it too: it is the one that decides.
func TestIntegration_RequirePKCEReachesTheEndpointsThroughTheClientLookup(t *testing.T) {
	s := newIntegrationStorage(t)
	ctx := context.Background()
	tn := seedTenant(t, s, "pkce-client.example.com", false)
	profile := testProfileRow(tn.id, "public-spa", false)
	profile.TokenEndpointAuthMethod = model.AuthMethodNone
	profile.RequirePKCE = true
	group := testGroupRow(tn.id, "g", false, tn.localIDP)
	require.NoError(t, s.CreateApplicationProfile(ctx, tn.id, profile))
	require.NoError(t, s.CreateApplicationGroup(ctx, tn.id, group))
	require.NoError(t, s.CreateApplication(ctx, tn.id, model.Application{
		ID: profile.ID, TenantID: tn.id, ProfileID: profile.ID, GroupID: group.ID, ClientID: "spa-client", ApplicationName: "SPA", IsEnabled: true,
	}))

	_, got, _, err := s.GetApplicationByClientID(ctx, tn.id, "spa-client")

	require.NoError(t, err)
	assert.True(t, got.RequirePKCE)
	assert.True(t, got.PKCERequired())
}
