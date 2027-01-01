package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The session of the console becomes the actor of the domain, built from what the adapter verified.
func TestAdminSession_BecomesTheActorOfTheTenantItWasMadeOn(t *testing.T) {
	tenant, profile := uuid.New(), uuid.New()
	session := &AdminSession{UserID: profile, PartitionID: 7, Via: "admin-sso"}

	actor := session.Actor(tenant)

	require.NoError(t, actor.Validate())
	assert.Equal(t, model.AuditActorUser, actor.Kind)
	assert.Equal(t, profile.String(), actor.ID)
	assert.Equal(t, tenant, actor.TenantID)
	assert.Equal(t, "admin-sso", actor.Via)
}

// A request without a verified administrator has no actor, and a use case refuses the empty one.
func TestAdminActor_ARequestWithoutAVerifiedAdministratorHasNoActor(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/admin/x", nil)

	actor, ok := adminActor(req)

	assert.False(t, ok)
	assert.ErrorIs(t, actor.Validate(), port.ErrActorRequired)
}

// An operator of the platform signs in through admin-sso and is a profile of the tenant: the actor of the console says so, and it
// is a person of the tenant whose console it is.
func TestAdminActor_AnOperatorWhoSignedInThroughAdminSSOIsNamedAsSuch(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()
	cookie := b.cookies[b.adminCookieName()]

	session, err := w.sso.ResolveSession(contextBackground(), w.tenant.ID, cookie)
	require.NoError(t, err)
	provider, err := w.storage.GetIdentityProviderByUUID(contextBackground(), w.tenant.ID, session.IdentityProviderID)
	require.NoError(t, err)

	assert.Equal(t, model.AdminSSOAliasName, provider.Alias, "the console of a tenant is entered through admin-sso")
	actor := (&AdminSession{UserID: session.UserProfileID, Via: provider.Alias}).Actor(w.tenant.ID)
	assert.NoError(t, actor.Validate())
	assert.Equal(t, w.tenant.ID, actor.TenantID)
}
