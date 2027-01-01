package service

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	refreshTestHost   = "idp.example.com"
	refreshTestClient = "refresh-client"
	refreshTestKey    = "hex:9d88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad"
)

// refreshWorld is a tenant with a client that may use the refresh grant, over the real in-memory storage and the real
// signer: no part of the token path is a mock, so what is checked is what a client would meet.
type refreshWorld struct {
	t         *testing.T
	svc       *OAuthService
	storage   *memory.Storage
	clock     *portmock.MockClock
	tenant    *model.Tenant
	app       *model.Application
	profile   *model.ApplicationProfile
	group     *model.ApplicationGroup
	partition *model.Partition
	userID    uuid.UUID
}

func newRefreshWorld(t *testing.T) *refreshWorld {
	t.Helper()
	ctx := context.Background()
	ctrl := minimock.NewController(t)
	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Now().UTC())

	signer, err := crypto.NewJWTSigner(storage, clock, http.DefaultClient, refreshTestKey, refreshTestHost, "unittest")
	require.NoError(t, err)
	idp := NewIdentityProviderService(storage, storage, signer, clock, nil)
	svc := NewOAuthService(storage, signer, nil, nil, clock, portmock.NewSSOSessionUseCaseMock(ctrl), NewOAuthValidatorService(idp))

	tenant := model.Tenant{
		ID: uuid.New(), Name: "Refresh", Domain: refreshTestHost, Scheme: "https", IsActive: true,
		Config: model.TenantConfig{PredefinedScopes: []string{"openid", "profile", "email", "offline_access", "api.read"}, RedirectWhitelist: []string{"https://app.example.com/cb"}},
	}
	require.NoError(t, storage.CreateTenant(ctx, tenant))
	// creating a tenant gives it a partition with the alias "default", which is the one this world uses: a second partition
	// with the same alias is what the database refuses
	partitions, err := storage.GetPartitions(ctx, tenant.ID)
	require.NoError(t, err)
	require.Len(t, partitions, 1)
	partition := &partitions[0]

	profile := model.ApplicationProfile{
		ID: uuid.New(), TenantID: tenant.ID, ProfileName: "web", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodClientSecretPost,
		GrantTypes:          []model.GrantType{model.GrantTypeAuthorizationCode, model.GrantTypeRefreshToken},
		ResponseTypes:       []model.ResponseType{model.ResponseTypeCode},
		AccessTokenLifetime: 15 * time.Minute, IDTokenLifetime: 15 * time.Minute, RefreshTokenLifetime: 24 * time.Hour,
		SigningAlgorithm: model.AlgRS256,
	}
	// A local sign-in provider in the partition of the user: the authorization request routes the client to it.
	localProviderID := uuid.New()
	require.NoError(t, storage.CreateIdentityProvider(ctx, tenant.ID, model.IdentityProvider{
		ID: localProviderID, TenantID: tenant.ID, IDPType: model.UsernamePasswordIDPType, Enabled: true, Alias: "local", Name: "Local", PartitionID: partition.ID,
	}))
	group := model.ApplicationGroup{
		ID: uuid.New(), TenantID: tenant.ID, GroupName: "web-group", IsEnabled: true,
		AllowedScopes: []string{"openid", "profile", "email", "offline_access", "api.read"}, DefaultScopes: []string{"openid"},
		AllowedAudiences: []string{"https://api.example.com"}, AllowedIDPIDs: []uuid.UUID{localProviderID}, RedirectURIs: []string{"https://app.example.com/cb"},
	}
	require.NoError(t, storage.CreateApplicationProfile(ctx, tenant.ID, profile))
	require.NoError(t, storage.CreateApplicationGroup(ctx, tenant.ID, group))
	app := model.Application{ID: uuid.New(), TenantID: tenant.ID, ProfileID: profile.ID, GroupID: group.ID, ClientID: refreshTestClient, ApplicationName: "App", IsEnabled: true}
	require.NoError(t, storage.CreateApplication(ctx, tenant.ID, app))

	return &refreshWorld{t: t, svc: svc, storage: storage, clock: clock, tenant: &tenant, app: &app, profile: &profile, group: &group, partition: partition, userID: uuid.New()}
}

// ensureUser makes sure the user who signs in exists and may sign in, as every real sign-in has one: a refresh looks the user up.
func (w *refreshWorld) ensureUser() {
	w.t.Helper()
	if _, err := w.storage.GetUserProfileByID(context.Background(), w.tenant.ID, w.partition.ID, w.userID); err != nil {
		w.setUser(func(*model.UserProfile) {})
	}
}

// setUser saves the user of the world, changed by the function: an account that is blocked or deactivated is made with it.
func (w *refreshWorld) setUser(change func(*model.UserProfile)) {
	w.t.Helper()
	user := model.UserProfile{
		ID: w.userID, TenantID: w.tenant.ID, PartitionID: w.partition.ID, PreferredUsername: "refresher", Email: "refresher@example.com",
		LifecycleState: model.LifecycleActivated,
	}
	change(&user)
	ctx := context.Background()
	if _, err := w.storage.GetUserProfileByID(ctx, w.tenant.ID, w.partition.ID, w.userID); err == nil {
		require.NoError(w.t, w.storage.UpdateUserProfile(ctx, w.tenant.ID, w.partition.ID, user))
		return
	}
	require.NoError(w.t, w.storage.SaveUserProfile(ctx, w.tenant.ID, w.partition.ID, user))
}

// signIn stores the authorization code a sign-in leaves behind and trades it for tokens, as the token endpoint does.
func (w *refreshWorld) signIn(scopes ...string) *model.TokenSetResponse {
	w.t.Helper()
	ctx := context.Background()
	w.ensureUser()
	code := uuid.NewString()
	require.NoError(w.t, w.storage.SaveAuthSession(ctx, model.AuthorizationCodeSession{
		Code: code, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: w.userID.String(),
		RedirectURI: "https://app.example.com/cb", Scopes: scopes, ExpiresAt: w.clock.Now().Add(time.Minute), SessionID: uuid.NewString(),
		ACRValues: "aal2", AMRValues: []string{"pwd", "otp"},
	}))
	tokens, err := w.svc.ExchangeCodeForTokens(ctx, port.ExchangeCodeForTokensCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: code, Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
	require.NoError(w.t, err)
	return tokens
}

func (w *refreshWorld) refresh(refreshToken string) (*model.TokenSetResponse, error) {
	return w.svc.RotateRefreshToken(context.Background(), port.RotateRefreshTokenCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RefreshToken: refreshToken, Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
}

// allowSessionRevocation lets the service end the browser session of a compromised family; tests that look at that call
// replace the use case with their own.
func (w *refreshWorld) allowSessionRevocation(t *testing.T) {
	t.Helper()
	sso := portmock.NewSSOSessionUseCaseMock(minimock.NewController(t))
	sso.RevokeSessionMock.Optional().Return(nil)
	w.svc.ssoUseCase = sso
}

func claimsOf(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(token, claims)
	require.NoError(t, err)
	return claims
}

// The refresh token is an opaque random string the client gets next to its access token. A client must be able to trade
// it for new tokens: this is what a refresh request is.
func TestRefresh_AnIssuedRefreshTokenCanBeTradedForNewTokens(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access", "api.read")
	require.NotEmpty(t, first.RefreshToken)

	second, err := w.refresh(first.RefreshToken)

	require.NoError(t, err)
	assert.NotEmpty(t, second.AccessToken)
	assert.NotEmpty(t, second.RefreshToken)
	assert.NotEqual(t, first.RefreshToken, second.RefreshToken, "a refresh token is used once and replaced")
	assert.NotEqual(t, first.AccessToken, second.AccessToken)
}

// The new tokens carry what the first ones did: the same subject, scopes, partition, assurance and audiences, and the same
// browser session, so signing out of that session still ends them.
func TestRefresh_TheNewTokensCarryWhatTheFirstOnesDid(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access", "api.read")
	before := claimsOf(t, first.AccessToken)

	second, err := w.refresh(first.RefreshToken)

	require.NoError(t, err)
	after := claimsOf(t, second.AccessToken)
	for _, claim := range []string{"sub", "sid", "azp", "pid", "acr", "amr", "aud", "scp", "tid", "iss"} {
		assert.Equal(t, before[claim], after[claim], "the %s claim is carried over", claim)
	}
	assert.NotEqual(t, before["jti"], after["jti"], "each access token has an identifier of its own")
	assert.Equal(t, w.partition.AliasName, after["pid"])
	assert.ElementsMatch(t, []any{"refresh-client", "https://api.example.com"}, after["aud"])
}

// The audiences are the ones the user authorised when the token was first issued, not the ones the group allows today.
func TestRefresh_AGroupThatChangedDoesNotWidenTheAudience(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	w.group.AllowedAudiences = []string{"https://api.example.com", "https://billing.example.com"}
	require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))

	second, err := w.refresh(first.RefreshToken)

	require.NoError(t, err)
	assert.ElementsMatch(t, []any{"refresh-client", "https://api.example.com"}, claimsOf(t, second.AccessToken)["aud"],
		"the audience that was authorised stays, whatever the group allows now")
}

// A used refresh token presented again means two parties hold it: the whole family is revoked, the new token of the first
// exchange included, so neither party can go on.
func TestRefresh_ReusingATokenRevokesTheWholeFamily(t *testing.T) {
	w := newRefreshWorld(t)
	w.allowSessionRevocation(t)
	first := w.signIn("openid", "offline_access")
	second, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)
	child := second.RefreshToken

	_, err = w.refresh(first.RefreshToken) // the stolen copy, presented after the real one was used
	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "compromise")

	_, err = w.refresh(child)
	assert.ErrorIs(t, err, port.ErrInvalidGrant, "the child token is gone with its family")
}

// The browser session behind a compromised family is ended too, or the thief could simply start again from it.
func TestRefresh_ReusingATokenEndsTheBrowserSession(t *testing.T) {
	ctrl := minimock.NewController(t)
	w := newRefreshWorld(t)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	w.svc.ssoUseCase = sso
	first := w.signIn("openid", "offline_access")
	sessionID := uuid.MustParse(claimsOf(t, first.AccessToken)["sid"].(string))
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)
	sso.RevokeSessionMock.Expect(minimock.AnyContext, w.tenant.ID, sessionID).Return(nil)

	_, err = w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.Equal(t, uint64(1), sso.RevokeSessionAfterCounter(), "the session of the family was ended once")
}

// Two requests that present the same token at the same moment: exactly one gets new tokens, and the other is treated as
// the replay it is. Without the conditional update both would pass the "is it used yet" check.
func TestRefresh_TwoRequestsWithTheSameTokenAtOnceSucceedOnlyOnce(t *testing.T) {
	ctrl := minimock.NewController(t)
	w := newRefreshWorld(t)
	sso := portmock.NewSSOSessionUseCaseMock(ctrl)
	sso.RevokeSessionMock.Optional().Return(nil)
	w.svc.ssoUseCase = sso
	first := w.signIn("openid", "offline_access")

	const requests = 16
	results := make([]error, requests)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = w.refresh(first.RefreshToken)
		}()
	}
	wg.Wait()

	succeeded := 0
	for _, err := range results {
		if err == nil {
			succeeded++
		}
	}
	assert.Equal(t, 1, succeeded, "exactly one request used the token")
}

func TestRefresh_ATokenOfAnotherClientIsRefused(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	other := *w.app
	other.ID, other.ClientID = uuid.New(), "someone-else"
	require.NoError(t, w.storage.CreateApplication(context.Background(), w.tenant.ID, other))

	_, err := w.svc.RotateRefreshToken(context.Background(), port.RotateRefreshTokenCommand{
		TenantID: w.tenant.ID, ClientID: "someone-else", RefreshToken: first.RefreshToken, Application: &other, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})

	assert.ErrorIs(t, err, port.ErrInvalidGrant, "a refresh token belongs to the client it was issued to")
}

func TestRefresh_ATokenOfAnotherTenantIsRefused(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	other := model.Tenant{ID: uuid.New(), Name: "Other", Domain: "other.example.com", Scheme: "https", IsActive: true}
	require.NoError(t, w.storage.CreateTenant(context.Background(), other))

	_, err := w.svc.RotateRefreshToken(context.Background(), port.RotateRefreshTokenCommand{
		TenantID: other.ID, ClientID: refreshTestClient, RefreshToken: first.RefreshToken, Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})

	assert.ErrorIs(t, err, port.ErrInvalidGrant)
}

func TestRefresh_AnExpiredTokenIsRefused(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	w.clock.Advance(w.profile.RefreshTokenLifetime + time.Second)

	_, err := w.refresh(first.RefreshToken)

	assert.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "expired")
}

func TestRefresh_ATokenThatDoesNotExistIsRefused(t *testing.T) {
	w := newRefreshWorld(t)
	for _, token := range []string{"", "not-a-token", "eyJhbGciOiJSUzI1NiJ9.e30.sig"} {
		_, err := w.refresh(token)
		assert.ErrorIs(t, err, port.ErrInvalidGrant, "token %q", token)
	}
}

// What the administrator switches off stops refreshing, even for a token that is still valid.
func TestRefresh_ADisabledClientCannotRefresh(t *testing.T) {
	for name, disable := range map[string]func(*refreshWorld){
		"the application": func(w *refreshWorld) { w.app.IsEnabled = false },
		"the group":       func(w *refreshWorld) { w.group.IsEnabled = false },
		"the profile":     func(w *refreshWorld) { w.profile.IsEnabled = false },
	} {
		t.Run(name, func(t *testing.T) {
			w := newRefreshWorld(t)
			first := w.signIn("openid", "offline_access")
			disable(w)

			_, err := w.refresh(first.RefreshToken)

			assert.ErrorIs(t, err, port.ErrInvalidGrant)
		})
	}
}

func TestRefresh_AProfileThatNoLongerAllowsRefreshingRefusesIt(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	w.profile.GrantTypes = []model.GrantType{model.GrantTypeAuthorizationCode}

	_, err := w.refresh(first.RefreshToken)

	assert.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "refresh")
}

// A deactivated tenant refreshes nothing, and the token stays usable once the tenant is active again.
func TestRefresh_ADeactivatedTenantRefreshesNothingAndKeepsTheToken(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	inactive := *w.tenant
	inactive.IsActive = false
	require.NoError(t, w.storage.CreateTenant(context.Background(), inactive))
	_, err := w.refresh(first.RefreshToken)
	require.ErrorIs(t, err, port.ErrInvalidGrant)
	require.NoError(t, w.storage.CreateTenant(context.Background(), *w.tenant))

	_, err = w.refresh(first.RefreshToken)

	assert.NoError(t, err, "the refusal did not use up the token")
}

// A refresh token stored before the record held what new tokens are built from is refused with a clear reason: the user
// signs in again, instead of getting tokens with no audience.
func TestRefresh_ATokenFromBeforeTheRecordHeldItsClaimsIsRefused(t *testing.T) {
	w := newRefreshWorld(t)
	require.NoError(t, w.storage.SaveRefreshToken(context.Background(), model.RefreshToken{
		TokenID: "legacy", TenantID: w.tenant.ID, ClientID: refreshTestClient, Subject: w.userID.String(), Scopes: []string{"openid"},
		TokenFamilyID: "fam", ExpiresAt: w.clock.Now().Add(time.Hour), SessionID: uuid.NewString(),
	}))

	_, err := w.refresh("legacy")

	assert.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "sign in again")
}

// The access token of the exchange is verified by the same signer: the refresh path hands out tokens a resource server
// accepts.
func TestRefresh_TheNewAccessTokenVerifies(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	second, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)
	signer, err := crypto.NewJWTSigner(w.storage, w.clock, http.DefaultClient, refreshTestKey, refreshTestHost, "unittest")
	require.NoError(t, err)

	claims, err := signer.VerifyToken(second.AccessToken)

	require.NoError(t, err)
	assert.Equal(t, w.userID.String(), claims["sub"])
}
