package http

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signedInBrowser signs a browser in to the console through the shared federation flow.
func (w *adminSignInWorld) signedInBrowser() *browser {
	w.t.Helper()
	b := w.newBrowser()
	state := b.startAdminSignIn()
	rec := b.get(port.RouteFederationCallback + "?state=" + url.QueryEscape(state) + "&code=c")
	require.Equal(w.t, http.StatusFound, rec.Code, rec.Body.String())
	require.Equal(w.t, http.StatusOK, b.get("/admin").Code)
	return b
}

// The console signs out by ending its own session and then the session at the identity provider it signed in
// through. Ending only its own would let the provider sign the browser straight back in (silent SSO), so the user
// would stay signed in after clicking sign out.
func TestAdminSignOut_EndsTheConsoleSessionAndSendsTheBrowserToTheIdentityProviderToEndItsSession(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()
	secret := b.cookies[b.adminCookieName()]

	rec := b.get("/admin/logout")

	require.Equal(t, http.StatusFound, rec.Code)
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https://"+e2eAdminHost+"/oauth/logout", location.Scheme+"://"+location.Host+location.Path,
		"the browser goes to the end_session_endpoint of the provider the console signed in through")
	assert.Equal(t, e2eUpstreamIDToken, location.Query().Get("id_token_hint"), "the ID token issued to the console identifies the session to end")
	assert.Equal(t, "https://"+e2eTenantHost+port.RouteAdmin, location.Query().Get("post_logout_redirect_uri"), "and the provider sends the browser back to the console")

	_, err = w.sso.ResolveSession(contextBackground(), w.tenant.ID, secret)
	require.ErrorIs(t, err, port.ErrSessionNotFound, "the session of the console is gone")
	assert.NotContains(t, b.cookies, b.adminCookieName(), "and its cookie is evicted")
}

func TestAdminSignOut_TheConsoleDoesNotOpenAgainWithoutCredentials(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	b.get("/admin/logout")
	w.upstream.endSession(e2eUpstreamIDToken) // the provider ends its session when the browser arrives at its end_session_endpoint

	rec := b.get("/admin")

	require.Equal(t, http.StatusFound, rec.Code, "the console starts a new sign-in")
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), e2eUpstreamAuth), "at the provider")
	assert.False(t, w.upstream.hasSession(), "which now has to ask for credentials, since its session is gone")

	// The cookie the browser holds now is the pending session of the new sign-in, which opens nothing.
	_, err := w.sso.ResolveSession(contextBackground(), w.tenant.ID, b.cookies[b.adminCookieName()])
	require.ErrorIs(t, err, port.ErrSessionNotFound)
}

// A provider with single logout switched off is only left through the console's own sign-out.
func TestAdminSignOut_WithoutSingleLogoutOnlyTheConsoleSessionEnds(t *testing.T) {
	w := newAdminSignInWorld(t)
	w.setSingleLogout(false)
	b := w.signedInBrowser()

	rec := b.get("/admin/logout")

	require.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, port.RouteAdmin, rec.Header().Get("Location"), "no detour through the provider")
}

func TestAdminSignOut_AFramedFrontChannelCallIsAnsweredWithoutARedirect(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	rec := b.get("/admin/logout?state=abc")

	assert.Equal(t, http.StatusOK, rec.Code, "the provider loads this in a hidden frame; redirecting it back would loop")
	assert.NotContains(t, b.cookies, b.adminCookieName())
}

func TestAdminSignOut_AnUnauthenticatedVisitIsJustSentToTheConsole(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.newBrowser()

	rec := b.get("/admin/logout")

	require.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, port.RouteAdmin, rec.Header().Get("Location"), "nothing to end, nobody to send away")
}

// The case from the console log: the user clicks sign out, the console ends its own session, and the provider
// (which still has a session) signs the browser straight back in through the federation callback. The provider must
// be told to end its session first, and the browser must then be asked for credentials.
func TestAdminSignOut_AfterSigningOutTheProviderNoLongerSignsTheBrowserBackIn(t *testing.T) {
	w := newAdminSignInWorld(t)
	b := w.signedInBrowser()

	// 1. The click. The console ends its session and sends the browser to the provider's end_session_endpoint.
	rec := b.get("/admin/logout")
	require.Equal(t, http.StatusFound, rec.Code)
	endSession, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)

	// 2. The browser arrives at the provider with the hint it was given; the provider ends its session.
	w.upstream.endSession(endSession.Query().Get("id_token_hint"))
	require.False(t, w.upstream.hasSession(), "the provider's session is gone")

	// 3. The provider sends the browser back to the console. It has no session at either level.
	back := b.get("/admin")
	require.Equal(t, http.StatusFound, back.Code)
	authorize, err := url.Parse(back.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, e2eUpstreamAuth, authorize.Scheme+"://"+authorize.Host+authorize.Path)

	// 4. At the provider the browser has to sign in: nothing completes silently.
	assert.False(t, w.upstream.completesSilently(), "without a session at the provider there is no silent sign-in")

	// 5. And without that completion the console stays closed.
	_, err = w.sso.ResolveSession(contextBackground(), w.tenant.ID, b.cookies[b.adminCookieName()])
	require.ErrorIs(t, err, port.ErrSessionNotFound)
}

// The same click without single logout shows why it is needed: the provider's session survives, so it would complete
// the next sign-in silently and the console would open again.
func TestAdminSignOut_WithoutSingleLogoutTheProviderWouldSignTheBrowserBackIn(t *testing.T) {
	w := newAdminSignInWorld(t)
	w.setSingleLogout(false)
	b := w.signedInBrowser()

	b.get("/admin/logout") // no detour through the provider
	b.get("/admin")        // starts a new sign-in at the provider

	assert.True(t, w.upstream.completesSilently(), "the provider still has its session and would sign the browser straight back in")
}
