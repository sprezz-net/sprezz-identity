package service

import (
	"context"
	"errors"
	"testing"

	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The token exchange (RFC 8693) trades a token of an upstream provider for tokens of this server. The storage and the signer
// are the real ones; the only stand-in is the check of the foreign token, which would fetch the key set of another server
// (crypto_external_test.go asks that of the real thing).

// externalCrypto reports what the foreign token says, without fetching anything.
type externalCrypto struct {
	*crypto.JWTSigner
	claims   *model.ExternalTokenClaims
	verify   error
	extract  error
	verified int
}

func (e *externalCrypto) ExtractUnverifiedMetadata(string) (string, string, error) {
	if e.extract != nil {
		return "", "", e.extract
	}
	return e.claims.Issuer, e.claims.Email, nil
}

// ParseAndVerifyExternalToken keeps the promises of the real check that these tests lean on (crypto_external_test.go asks
// them of the real one): the provider has a key set to verify against, and the token was issued by the provider's issuer.
func (e *externalCrypto) ParseAndVerifyExternalToken(_ context.Context, _ string, jwksURI, expectedIssuer string) (*model.ExternalTokenClaims, error) {
	e.verified++
	if e.verify != nil {
		return nil, e.verify
	}
	if jwksURI == "" || e.claims.Issuer != expectedIssuer {
		return nil, errors.New("the token was not issued by this provider")
	}
	return e.claims, nil
}

const upstreamIssuer = "https://upstream.example"

// exchangeWorld is the refresh world plus an upstream provider that the group of the client allows.
type exchangeWorld struct {
	*refreshWorld
	ext      *externalCrypto
	exchange *OAuthService
	upstream model.IdentityProvider
}

func newExchangeWorld(t *testing.T, configure func(*model.IdentityProvider)) *exchangeWorld {
	t.Helper()
	w := &exchangeWorld{refreshWorld: newRefreshWorld(t)}
	ctx := context.Background()

	signer, err := crypto.NewJWTSigner(w.storage, w.clock, nil, refreshTestKey, refreshTestHost, "unittest")
	require.NoError(t, err)
	w.ext = &externalCrypto{JWTSigner: signer, claims: &model.ExternalTokenClaims{Issuer: upstreamIssuer, Subject: "ext-1", Email: "carol@example.com", EmailVerified: true}}
	w.exchange = NewOAuthService(w.storage, w.ext, nil, nil, w.clock, nil, w.svc.validator)

	w.upstream = model.IdentityProvider{
		ID: uuid.New(), TenantID: w.tenant.ID, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "upstream", Name: "Upstream",
		PartitionID: w.partition.ID, Issuer: upstreamIssuer,
		Config: model.IdentityProviderConfig{JwksURI: upstreamIssuer + "/jwks", AutoProvisionUser: true, AutoVerifyEmail: true},
	}
	if configure != nil {
		configure(&w.upstream)
	}
	require.NoError(t, w.storage.CreateIdentityProvider(ctx, w.tenant.ID, w.upstream))
	w.group.AllowedIDPIDs = append(w.group.AllowedIDPIDs, w.upstream.ID)
	require.NoError(t, w.storage.UpdateApplicationGroup(ctx, w.tenant.ID, *w.group))
	return w
}

func (w *exchangeWorld) do() (*model.TokenSetResponse, error) {
	return w.exchange.ExchangeExternalToken(context.Background(), w.tenant.ID, refreshTestClient, "upstream-jwt", model.TokenTypeIDToken)
}

func (w *exchangeWorld) profileByEmail(t *testing.T, email string) *model.UserProfile {
	t.Helper()
	p, err := w.storage.FindProfileByEmail(context.Background(), w.tenant.ID, w.partition.ID, email)
	require.NoError(t, err)
	return p
}

func (w *exchangeWorld) saveUser(t *testing.T, change func(*model.UserProfile)) model.UserProfile {
	t.Helper()
	user := model.UserProfile{ID: uuid.New(), TenantID: w.tenant.ID, PartitionID: w.partition.ID, Email: "carol@example.com", PreferredUsername: "carol", Name: "Carol", LifecycleState: model.LifecycleActivated}
	if change != nil {
		change(&user)
	}
	require.NoError(t, w.storage.SaveUserProfile(context.Background(), w.tenant.ID, w.partition.ID, user))
	return user
}

// The first exchange of a stranger creates their user and links it, and the next one finds that user by the link.
func TestExchange_AFirstExchangeCreatesTheUserAndLinksItAndTheNextOneFindsItByTheLink(t *testing.T) {
	w := newExchangeWorld(t, nil)

	first, err := w.do()

	require.NoError(t, err)
	assert.NotEmpty(t, first.AccessToken)
	user := w.profileByEmail(t, "carol@example.com")
	assert.True(t, user.EmailVerified, "the provider verifies addresses and is trusted to")
	assert.Equal(t, w.partition.ID, user.PartitionID, "the user lives in the partition of the provider")
	assert.Equal(t, model.LifecycleActivated, user.LifecycleState)
	claims := claimsOf(t, first.AccessToken)
	assert.Equal(t, user.ID.String(), claims["sub"])
	assert.Equal(t, w.partition.AliasName, claims["pid"])

	identity, err := w.storage.GetUserIdentityByProviderAndExternalID(context.Background(), w.tenant.ID, w.partition.ID, w.upstream.ID, "ext-1")
	require.NoError(t, err, "the exchange linked the provider subject to the user")
	assert.Equal(t, user.ID, identity.UserProfileID)

	w.ext.claims.Email = "carol.changed@example.com" // the address moved; the link still says who this is
	second, err := w.do()
	require.NoError(t, err)
	assert.Equal(t, user.ID.String(), claimsOf(t, second.AccessToken)["sub"], "the same user, found by the link and not by the address")
	_, err = w.storage.FindProfileByEmail(context.Background(), w.tenant.ID, w.partition.ID, "carol.changed@example.com")
	assert.ErrorIs(t, err, port.ErrUserProfileNotFound, "and no second user was made")
}

func TestExchange_ACreatedUserIsMarkedVerifiedOnlyWhenTheProviderIsTrustedToVerify(t *testing.T) {
	w := newExchangeWorld(t, func(p *model.IdentityProvider) { p.Config.AutoVerifyEmail = false })

	_, err := w.do()

	require.NoError(t, err)
	assert.False(t, w.profileByEmail(t, "carol@example.com").EmailVerified, "the provider is not trusted to verify addresses: the user has to confirm theirs")
}

func TestExchange_AVerifiedEmailOfAnExistingUserLinksThemAndCreatesNobody(t *testing.T) {
	w := newExchangeWorld(t, nil)
	ctx := context.Background()
	existing := w.saveUser(t, nil)

	tokens, err := w.do()

	require.NoError(t, err)
	assert.Equal(t, existing.ID.String(), claimsOf(t, tokens.AccessToken)["sub"])
	identity, err := w.storage.GetUserIdentityByProviderAndExternalID(ctx, w.tenant.ID, w.partition.ID, w.upstream.ID, "ext-1")
	require.NoError(t, err)
	assert.Equal(t, existing.ID, identity.UserProfileID)
	users, err := w.storage.GetUserProfilesByTenant(ctx, w.tenant.ID, w.partition.ID)
	require.NoError(t, err)
	assert.Len(t, users, 1, "the existing user was used, and nobody was created")
}

// An address the provider did not verify must never reach an account: it would let a provider that does not check addresses
// take over the account of whoever owns the address.
func TestExchange_AnAddressTheProviderDidNotVerifyReachesNoAccountAndCreatesNoUser(t *testing.T) {
	w := newExchangeWorld(t, nil)
	ctx := context.Background()
	w.saveUser(t, nil)
	w.ext.claims.EmailVerified = false

	tokens, err := w.do()

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorIs(t, err, port.ErrExternalEmailNotVerified)
	assert.Nil(t, tokens)
	_, lerr := w.storage.GetUserIdentityByProviderAndExternalID(ctx, w.tenant.ID, w.partition.ID, w.upstream.ID, "ext-1")
	assert.Error(t, lerr, "no link to the account of that address was made")

	t.Run("a subject that is already linked is let in whatever the token says about the address", func(t *testing.T) {
		w.ext.claims.EmailVerified = true
		_, err := w.do()
		require.NoError(t, err)
		w.ext.claims.EmailVerified = false
		_, err = w.do()
		assert.NoError(t, err, "the link says who this is; the address is not consulted")
	})
}

func TestExchange_WithoutAutoProvisioningAStrangerIsRefusedAndAnExistingUserIsStillLinked(t *testing.T) {
	w := newExchangeWorld(t, func(p *model.IdentityProvider) { p.Config.AutoProvisionUser = false })

	_, err := w.do()

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "auto-provisioning is disabled")
	_, ferr := w.storage.FindProfileByEmail(context.Background(), w.tenant.ID, w.partition.ID, "carol@example.com")
	assert.ErrorIs(t, ferr, port.ErrUserProfileNotFound, "no user was made")

	user := w.saveUser(t, nil)
	tokens, err := w.do()
	require.NoError(t, err, "a user who exists is found by the address and linked")
	assert.Equal(t, user.ID.String(), claimsOf(t, tokens.AccessToken)["sub"])
}

// The gate of the password sign-in and of the federated callback applies here too. Before, the exchange let in a user that
// was blocked, deactivated or not yet approved, because the provider vouched for them.
func TestExchange_AUserWhoMayNotSignInGetsNoTokensWhateverTheProviderSays(t *testing.T) {
	for name, state := range map[string]func(*model.UserProfile){
		"blocked":     func(u *model.UserProfile) { u.Blocked = true },
		"deactivated": func(u *model.UserProfile) { u.LifecycleState = model.LifecycleDeactivated },
		"requested":   func(u *model.UserProfile) { u.LifecycleState = model.LifecycleRequested },
		"invited":     func(u *model.UserProfile) { u.LifecycleState = model.LifecycleInvited },
	} {
		t.Run(name, func(t *testing.T) {
			w := newExchangeWorld(t, nil)
			w.saveUser(t, state)

			tokens, err := w.do()

			require.ErrorIs(t, err, port.ErrInvalidGrant)
			assert.Nil(t, tokens)
			_, lerr := w.storage.GetUserIdentityByProviderAndExternalID(context.Background(), w.tenant.ID, w.partition.ID, w.upstream.ID, "ext-1")
			assert.Error(t, lerr, "and the provider subject was not linked to the account either")
		})
	}

	t.Run("a user who is linked and then blocked", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		_, err := w.do()
		require.NoError(t, err)
		user := w.profileByEmail(t, "carol@example.com")
		user.Blocked = true
		require.NoError(t, w.storage.UpdateUserProfile(context.Background(), w.tenant.ID, w.partition.ID, *user))

		_, err = w.do()

		assert.ErrorIs(t, err, port.ErrInvalidGrant, "an administrator who blocks a user also stops the tokens of the provider")
	})
}

// What is refused before anything is trusted: the type of the token, an unreadable or unsigned one, a provider that is
// unknown, switched off or not allowed for the client, and a client that is not there.
func TestExchange_TheTokenIsRefusedUnlessItsProviderIsKnownEnabledAndAllowedForTheClient(t *testing.T) {
	cases := map[string]struct {
		mutate func(*exchangeWorld)
		want   string
	}{
		"a token whose metadata cannot be read": {func(w *exchangeWorld) { w.ext.extract = errors.New("not a jwt") }, "metadata extraction failed"},
		"a token without an issuer":             {func(w *exchangeWorld) { w.ext.claims.Issuer = "" }, ""},
		"a signature that does not verify":      {func(w *exchangeWorld) { w.ext.verify = errors.New("bad signature") }, "signature verification failed"},
		"a token without a subject":             {func(w *exchangeWorld) { w.ext.claims.Subject = "" }, "missing mandatory credentials"},
		"a token without an address":            {func(w *exchangeWorld) { w.ext.claims.Email = "" }, "missing mandatory credentials"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newExchangeWorld(t, nil)
			c.mutate(w)

			tokens, err := w.do()

			require.ErrorIs(t, err, port.ErrInvalidGrant, "every refusal is invalid_grant")
			assert.Nil(t, tokens)
			if c.want != "" {
				assert.ErrorContains(t, err, c.want)
			}
		})
	}

	t.Run("a subject token that is not an ID token", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		_, err := w.exchange.ExchangeExternalToken(context.Background(), w.tenant.ID, refreshTestClient, "upstream-jwt", model.TokenType("urn:ietf:params:oauth:token-type:access_token"))
		require.ErrorIs(t, err, port.ErrInvalidGrant)
		assert.Equal(t, 0, w.ext.verified, "nothing about the token was looked at")
	})

	t.Run("an issuer that no provider has, from a domain no provider has either", func(t *testing.T) {
		w := newExchangeWorld(t, func(p *model.IdentityProvider) { p.Issuer = "https://someone.else" })
		w.ext.claims.Issuer = "https://stranger.example"
		w.ext.claims.Email = "carol@nowhere.example"
		w.group.AllowedIDPIDs = []uuid.UUID{w.group.AllowedIDPIDs[0]}
		require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))
		require.NoError(t, w.storage.DeleteIdentityProvider(context.Background(), w.tenant.ID, w.upstream.ID))

		_, err := w.do()

		require.ErrorIs(t, err, port.ErrInvalidGrant)
	})

	t.Run("a provider that is switched off is never matched, and the token is not trusted through another one", func(t *testing.T) {
		w := newExchangeWorld(t, func(p *model.IdentityProvider) { p.Enabled = false })
		_, err := w.do()
		require.ErrorIs(t, err, port.ErrInvalidGrant)
		assert.Equal(t, 0, w.ext.verified, "the token was refused before its signature was looked at")
	})

	t.Run("a provider the group of the client does not allow", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		w.group.AllowedIDPIDs = []uuid.UUID{w.group.AllowedIDPIDs[0]}
		require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))
		_, err := w.do()
		require.ErrorIs(t, err, port.ErrInvalidGrant)
		assert.ErrorContains(t, err, "not authorized for use with this application client group")
	})

	t.Run("a client that is unknown, or switched off", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		_, err := w.exchange.ExchangeExternalToken(context.Background(), w.tenant.ID, "no-such-client", "upstream-jwt", model.TokenTypeIDToken)
		require.Error(t, err)
		w.app.IsEnabled = false
		require.NoError(t, w.storage.UpdateApplication(context.Background(), w.tenant.ID, w.app.ClientID, *w.app))
		_, err = w.do()
		assert.ErrorIs(t, err, port.ErrInvalidGrant)
	})
}

// A token is routed to its provider by the issuer first. Routing by the domain of the address, or to a provider that is not a
// directory of passwords, only finds a provider whose issuer is the token's, because the real check refuses any other token.
func TestExchange_TheProviderIsFoundByIssuerThenByTheDomainOfTheAddressThenByTheFederatedOne(t *testing.T) {
	t.Run("by the issuer, among several providers", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		other := model.IdentityProvider{ID: uuid.New(), TenantID: w.tenant.ID, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "aaa-other", Name: "Other",
			PartitionID: w.partition.ID, Issuer: "https://other.example", Config: model.IdentityProviderConfig{JwksURI: "https://other.example/jwks", AutoProvisionUser: true}}
		require.NoError(t, w.storage.CreateIdentityProvider(context.Background(), w.tenant.ID, other))
		w.group.AllowedIDPIDs = append(w.group.AllowedIDPIDs, other.ID)
		require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))

		_, err := w.do()

		require.NoError(t, err)
		_, lerr := w.storage.GetUserIdentityByProviderAndExternalID(context.Background(), w.tenant.ID, w.partition.ID, w.upstream.ID, "ext-1")
		assert.NoError(t, lerr, "the user is linked to the provider of the issuer, and not to the one that sorts first")
	})

	t.Run("by the domain of the address when no provider names the issuer", func(t *testing.T) {
		w := newExchangeWorld(t, func(p *model.IdentityProvider) { p.Config.DomainAliases = []string{"Corp.Example"} })
		w.ext.claims.Email = "carol@CORP.example"
		providers, err := w.storage.GetEnabledIdentityProviders(context.Background(), w.tenant.ID)
		require.NoError(t, err)

		found, err := w.exchange.matchIdentityProvider(context.Background(), w.tenant.ID, "https://nobody.example", w.ext.claims.Email)

		require.NoError(t, err)
		assert.Equal(t, w.upstream.ID, found.ID, "%d providers, and the domain points at one", len(providers))
	})

	t.Run("the domain of the address is matched whatever its case, and not by the fallback", func(t *testing.T) {
		w := newExchangeWorld(t, func(p *model.IdentityProvider) { p.Config.DomainAliases = []string{"Corp.Example"} })
		// another federated provider that sorts first and names no domain: the fallback would pick it, so only a real match of the
		// domain can find the right one
		decoy := model.IdentityProvider{ID: uuid.New(), TenantID: w.tenant.ID, IDPType: model.OpenIDConnectIDPType, Enabled: true, Alias: "aaa-decoy", Name: "Decoy",
			PartitionID: w.partition.ID, Issuer: "https://decoy.example"}
		require.NoError(t, w.storage.CreateIdentityProvider(context.Background(), w.tenant.ID, decoy))

		found, err := w.exchange.matchIdentityProvider(context.Background(), w.tenant.ID, "https://nobody.example", "carol@corp.EXAMPLE")

		require.NoError(t, err)
		assert.Equal(t, w.upstream.ID, found.ID)
		fallback, err := w.exchange.matchIdentityProvider(context.Background(), w.tenant.ID, "https://nobody.example", "carol@elsewhere.example")
		require.NoError(t, err)
		assert.Equal(t, decoy.ID, fallback.ID, "and an address of another domain falls through to the first federated provider")
	})

	t.Run("to a provider that is not a password directory when nothing else matches", func(t *testing.T) {
		w := newExchangeWorld(t, nil)

		found, err := w.exchange.matchIdentityProvider(context.Background(), w.tenant.ID, "https://nobody.example", "carol@nowhere.example")

		require.NoError(t, err)
		assert.Equal(t, w.upstream.ID, found.ID)
	})

	t.Run("a directory of passwords is never a match: it cannot vouch for a foreign token", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		w.group.AllowedIDPIDs = w.group.AllowedIDPIDs[:1]
		require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))
		require.NoError(t, w.storage.DeleteIdentityProvider(context.Background(), w.tenant.ID, w.upstream.ID))

		found, err := w.exchange.matchIdentityProvider(context.Background(), w.tenant.ID, "https://nobody.example", "carol@nowhere.example")

		require.Error(t, err)
		assert.Nil(t, found)
		_, err = w.do()
		require.ErrorIs(t, err, port.ErrInvalidGrant)
		assert.Equal(t, 0, w.ext.verified, "the token was refused before its signature was looked at")
	})
}

// The scopes of an exchange are the default scopes of the group, kept to what the tenant lists.
func TestExchange_TheScopesAreTheGroupsDefaultsKeptToWhatTheTenantAllows(t *testing.T) {
	w := newExchangeWorld(t, nil)
	w.group.DefaultScopes = []string{"openid", "profile", "not-listed"}
	require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))

	tokens, err := w.do()

	require.NoError(t, err)
	assert.ElementsMatch(t, []any{"openid", "profile"}, claimsOf(t, tokens.AccessToken)["scp"], "a scope the tenant does not list is dropped")

	t.Run("a group without defaults gets the basic scopes", func(t *testing.T) {
		w := newExchangeWorld(t, nil)
		w.group.DefaultScopes = nil
		require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, *w.group))

		tokens, err := w.do()

		require.NoError(t, err)
		assert.ElementsMatch(t, []any{"openid", "profile", "email"}, claimsOf(t, tokens.AccessToken)["scp"])
	})
}

func TestExchange_ALoginIsCountedAndTheClientIsLinkedToTheSessionItGot(t *testing.T) {
	w := newExchangeWorld(t, nil)

	first, err := w.do()
	require.NoError(t, err)
	_, err = w.do()
	require.NoError(t, err)

	user := w.profileByEmail(t, "carol@example.com")
	identities, err := w.storage.GetUserIdentitiesByProfileID(context.Background(), w.tenant.ID, w.partition.ID, user.ID)
	require.NoError(t, err)
	require.Len(t, identities, 1)
	assert.Equal(t, w.upstream.ID, identities[0].IdentityProviderID)
	assert.GreaterOrEqual(t, identities[0].LoginCount, 2, "a token exchange has no browser session, so each one is the sign-in and is counted")

	sid, _ := claimsOf(t, first.AccessToken)["sid"].(string)
	require.NotEmpty(t, sid)
	apps, err := w.storage.GetApplicationsLogoutContextBySession(context.Background(), w.tenant.ID, sid)
	require.NoError(t, err)
	require.Len(t, apps, 1, "single logout will reach the client of the session the exchange made")
	assert.Equal(t, refreshTestClient, apps[0].ClientID)
}
