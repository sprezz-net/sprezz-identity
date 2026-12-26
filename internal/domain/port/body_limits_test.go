package port

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// Which class of body a route takes
// =============================================================================

func TestBodyLimits_EveryRouteOfTheServerHasTheClassItsPurposeCallsFor(t *testing.T) {
	tests := []struct {
		path string
		want BodyClass
	}{
		{RouteToken, BodyClassOAuth},
		{RoutePAR, BodyClassOAuth},
		{RouteIntrospect, BodyClassOAuth},
		{RouteRevoke, BodyClassOAuth},
		{RouteAuthorize, BodyClassOAuth},
		{RouteFederationCallback, BodyClassOAuth},
		{RouteRegister, BodyClassRegistration},
		{RouteWebLogin, BodyClassForm},
		{RouteWebSignUp, BodyClassForm},
		{RouteWebLogout, BodyClassForm},
		{RouteRoot, BodyClassForm},
		{RouteWebProfile, BodyClassForm},
		{RouteWebProfile + RouteWebProfilePassword, BodyClassForm},
		{RouteWebProfile + RouteWebProfileEmail, BodyClassForm},
		{RouteAdmin, BodyClassAdmin},
		{RouteAdmin + RouteAdminApplications, BodyClassAdmin},
		{RouteAdmin + RouteAdminIdentityProviders + "/some-id/connection", BodyClassAdmin},
		{RouteAdmin + RouteAdminTenants, BodyClassAdmin},
		// Not a route this table names: it fails small.
		{RouteUserInfo, BodyClassDefault},
		{RouteWellKnownKeys, BodyClassDefault},
		{"/", BodyClassForm},
		{"/something/new", BodyClassDefault},
		{"", BodyClassDefault},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, ClassOfPath(tc.path))
		})
	}
}

// A path that merely starts like a prefix is not that route: /administrator is not /admin, and /profiles is not /profile.
func TestBodyLimits_APathThatOnlyLooksLikeAPrefixIsNotThatRoute(t *testing.T) {
	assert.Equal(t, BodyClassDefault, ClassOfPath("/administrator"))
	assert.Equal(t, BodyClassDefault, ClassOfPath("/administrator/x"))
	assert.Equal(t, BodyClassDefault, ClassOfPath("/profiles"))
	assert.Equal(t, BodyClassDefault, ClassOfPath("/oauth/token/extra"))
	assert.Equal(t, BodyClassDefault, ClassOfPath("/oauth/tokens"))
}

// A route added later, and not named here, is limited from its first day.
func TestBodyLimits_AnUnknownRouteTakesTheDefaultLimit(t *testing.T) {
	limits := BodyLimits{Default: 1000, OAuth: 2000, Registration: 3000, Form: 4000, Admin: 5000}

	assert.Equal(t, int64(1000), limits.For(ClassOfPath("/a/route/added/later")))
}

func TestBodyLimits_ForGivesTheLimitOfEachClass(t *testing.T) {
	limits := BodyLimits{Default: 1, OAuth: 2, Registration: 3, Form: 4, Admin: 5}

	assert.Equal(t, int64(1), limits.For(BodyClassDefault))
	assert.Equal(t, int64(2), limits.For(BodyClassOAuth))
	assert.Equal(t, int64(3), limits.For(BodyClassRegistration))
	assert.Equal(t, int64(4), limits.For(BodyClassForm))
	assert.Equal(t, int64(5), limits.For(BodyClassAdmin))
	assert.Equal(t, int64(1), limits.For(BodyClass(99)), "a class that does not exist is the default")
}
