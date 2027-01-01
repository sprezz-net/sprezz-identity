package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// Token endpoint: binding the tokens issued for a code
// ============================================================================

// A client that sends a proof gets tokens bound to its key, and is told so.
func TestDPoP_ACodeTradedWithAProofGivesTokensBoundToTheKey(t *testing.T) {
	for _, alg := range []string{"ES256", "EdDSA", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			w := newRefreshWorld(t)
			key := newClientKey(t, alg)

			tokens, err := w.signInWithProof(key.proofFor(t, w, "POST", dpopTokenURL, nil), "openid", "offline_access")

			require.NoError(t, err)
			assert.Equal(t, "DPoP", tokens.TokenType)
			want := w.thumbprintOf(t, key)
			assert.Equal(t, want, cnfOf(t, tokens.AccessToken)["jkt"], "the access token names the key")
			assert.Equal(t, want, cnfOf(t, tokens.IDToken)["jkt"])
			stored, err := w.storage.GetRefreshToken(context.Background(), tokens.RefreshToken)
			require.NoError(t, err)
			assert.Equal(t, want, stored.ConfirmationJKT, "and so does the refresh token")
		})
	}
}

func TestDPoP_ACodeTradedWithoutAProofGivesBearerTokens(t *testing.T) {
	w := newRefreshWorld(t)

	tokens, err := w.signInWithProof("", "openid", "offline_access")

	require.NoError(t, err)
	assert.Equal(t, "Bearer", tokens.TokenType)
	assert.Nil(t, cnfOf(t, tokens.AccessToken))
}

// A proof that is wrong is refused with invalid_dpop_proof.
func TestDPoP_ABadProofIsRefused(t *testing.T) {
	key := newClientKey(t, "ES256")
	tests := []struct {
		name  string
		proof func(w *refreshWorld) string
	}{
		{"garbage", func(*refreshWorld) string { return "garbage" }},
		{"another method", func(w *refreshWorld) string { return key.proofFor(t, w, "GET", dpopTokenURL, nil) }},
		{"another host", func(w *refreshWorld) string {
			return key.proofFor(t, w, "POST", "https://evil.example.com/oauth/token", nil)
		}},
		{"another path", func(w *refreshWorld) string {
			return key.proofFor(t, w, "POST", "https://"+refreshTestHost+"/oauth/userinfo", nil)
		}},
		{"not a URL", func(w *refreshWorld) string { return key.proofFor(t, w, "POST", "%%%", nil) }},
		{"too old", func(w *refreshWorld) string {
			return key.proofFor(t, w, "POST", dpopTokenURL, map[string]any{"iat": w.clock.Now().Add(-3 * time.Minute).Unix()})
		}},
		{"from the future", func(w *refreshWorld) string {
			return key.proofFor(t, w, "POST", dpopTokenURL, map[string]any{"iat": w.clock.Now().Add(3 * time.Minute).Unix()})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRefreshWorld(t)

			_, err := w.signInWithProof(tc.proof(w), "openid")

			assert.ErrorIs(t, err, port.ErrInvalidDPoPProof)
		})
	}
}

// The code is consumed only after the proof is accepted, so a client that sent a wrong proof can try again.
func TestDPoP_ABadProofDoesNotSpendTheCode(t *testing.T) {
	w := newRefreshWorld(t)
	key := newClientKey(t, "ES256")
	w.ensureUser()
	code := "code-kept"
	require.NoError(t, w.storage.SaveAuthSession(context.Background(), model.AuthorizationCodeSession{
		Code: code, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: w.userID.String(),
		RedirectURI: "https://app.example.com/cb", Scopes: []string{"openid"}, ExpiresAt: w.clock.Now().Add(time.Minute), SessionID: "s",
	}))
	trade := func(proof string) error {
		_, err := w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
			TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: code, DPoPProof: proof,
			Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
		})
		return err
	}

	require.ErrorIs(t, trade(key.proofFor(t, w, "GET", dpopTokenURL, nil)), port.ErrInvalidDPoPProof)

	assert.NoError(t, trade(key.proofFor(t, w, "POST", dpopTokenURL, nil)), "the code still works with a right proof")
}

// A proof is used once: presenting the same one again is a replay, however fast, and is refused.
func TestDPoP_AProofCannotBeUsedTwice(t *testing.T) {
	w := newRefreshWorld(t)
	key := newClientKey(t, "ES256")
	proof := key.proofFor(t, w, "POST", dpopTokenURL, nil)

	_, first := w.signInWithProof(proof, "openid")
	_, second := w.signInWithProof(proof, "openid")

	require.NoError(t, first)
	assert.ErrorIs(t, second, port.ErrInvalidDPoPProof)
}

// The query and the fragment do not count (RFC 9449 section 4.3), nor does the spelling of the scheme, the host or the
// default port.
func TestDPoP_TheURLOfTheProofIsComparedWithoutQueryOrFragment(t *testing.T) {
	key := newClientKey(t, "ES256")
	for _, htu := range []string{
		dpopTokenURL + "?a=b", dpopTokenURL + "#frag", "HTTPS://" + "IDP.Example.com" + ":443/oauth/token",
	} {
		t.Run(htu, func(t *testing.T) {
			w := newRefreshWorld(t)

			_, err := w.signInWithProof(key.proofFor(t, w, "POST", htu, nil), "openid")

			assert.NoError(t, err)
		})
	}
}

const (
	dpopTokenURL    = "https://" + refreshTestHost + "/oauth/token"
	dpopUserInfoURL = "https://" + refreshTestHost + "/oauth/userinfo"
)

// ============================================================================
// Helpers: the keys, proofs and sign-ins of a client
// ============================================================================

// clientKey is a key pair a client holds, in the algorithm it chose.
type clientKey struct {
	method  jwt.SigningMethod
	private any
	jwk     map[string]any
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newClientKey(t *testing.T, alg string) clientKey {
	t.Helper()
	switch alg {
	case "EdDSA":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return clientKey{jwt.SigningMethodEdDSA, priv, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64url(pub)}}
	case "RS256":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return clientKey{jwt.SigningMethodRS256, k, map[string]any{"kty": "RSA", "n": b64url(k.N.Bytes()), "e": b64url(big.NewInt(int64(k.E)).Bytes())}}
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return clientKey{jwt.SigningMethodES256, k, map[string]any{
			"kty": "EC", "crv": "P-256", "x": b64url(k.X.FillBytes(make([]byte, 32))), "y": b64url(k.Y.FillBytes(make([]byte, 32))),
		}}
	}
}

// proofFor signs a DPoP proof for a request. Each proof has a jti of its own, as the RFC asks; a claim given as nil in
// extra is left out.
func (k clientKey) proofFor(t *testing.T, w *refreshWorld, method, url string, extra map[string]any) string {
	t.Helper()
	claims := jwt.MapClaims{"jti": uuid.NewString(), "htm": method, "htu": url, "iat": w.clock.Now().Unix()}
	for name, value := range extra {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	tok := jwt.NewWithClaims(k.method, claims)
	tok.Header["typ"] = "dpop+jwt"
	tok.Header["jwk"] = k.jwk
	signed, err := tok.SignedString(k.private)
	require.NoError(t, err)
	return signed
}

// thumbprintOf is the jkt the server computes for the key.
func (w *refreshWorld) thumbprintOf(t *testing.T, key clientKey) string {
	t.Helper()
	proof, err := w.svc.crypto.VerifyDPoPProof(key.proofFor(t, w, "POST", dpopTokenURL, nil))
	require.NoError(t, err)
	return proof.JKT
}

// signInWithProof is signIn with a DPoP header on the token request.
func (w *refreshWorld) signInWithProof(proof string, scopes ...string) (*model.TokenSetResponse, error) {
	w.t.Helper()
	w.ensureUser()
	code := uuid.NewString()
	require.NoError(w.t, w.storage.SaveAuthSession(context.Background(), model.AuthorizationCodeSession{
		Code: code, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: w.userID.String(),
		RedirectURI: "https://app.example.com/cb", Scopes: scopes, ExpiresAt: w.clock.Now().Add(time.Minute), SessionID: uuid.NewString(),
		ACRValues: "aal2", AMRValues: []string{"pwd"},
	}))
	return w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: code, DPoPProof: proof,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
}

func (w *refreshWorld) refreshWithProof(refreshToken, proof string) (*model.TokenSetResponse, error) {
	return w.svc.RotateRefreshToken(context.Background(), port.RotateRefreshTokenCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RefreshToken: refreshToken, DPoPProof: proof,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
}

func cnfOf(t *testing.T, token string) map[string]any {
	t.Helper()
	cnf, _ := claimsOf(t, token)["cnf"].(map[string]any)
	return cnf
}

// ============================================================================
// Token endpoint: refresh and client credentials grants
// ============================================================================

// signInBound is a sign-in of a client that holds a key and proves it.
func (w *refreshWorld) signInBound(key clientKey) *model.TokenSetResponse {
	w.t.Helper()
	tokens, err := w.signInWithProof(key.proofFor(w.t, w, "POST", dpopTokenURL, nil), "openid", "offline_access")
	require.NoError(w.t, err)
	return tokens
}

// A refresh token bound to a key is refreshed with a proof of that key, and the new tokens stay bound to it.
func TestDPoP_ABoundRefreshTokenRefreshesWithTheSameKey(t *testing.T) {
	for _, alg := range []string{"ES256", "EdDSA", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			w := newRefreshWorld(t)
			key := newClientKey(t, alg)
			first := w.signInBound(key)

			second, err := w.refreshWithProof(first.RefreshToken, key.proofFor(t, w, "POST", dpopTokenURL, nil))

			require.NoError(t, err)
			assert.Equal(t, "DPoP", second.TokenType)
			assert.Equal(t, w.thumbprintOf(t, key), cnfOf(t, second.AccessToken)["jkt"])
			third, err := w.refreshWithProof(second.RefreshToken, key.proofFor(t, w, "POST", dpopTokenURL, nil))
			require.NoError(t, err, "and the next refresh token is bound the same way")
			assert.Equal(t, "DPoP", third.TokenType)
		})
	}
}

// Someone who stole the refresh token has not got the key: without a proof, or with a proof of another key, nothing is
// issued, and the token stays unused for its owner.
func TestDPoP_AStolenBoundRefreshTokenIsOfNoUse(t *testing.T) {
	w := newRefreshWorld(t)
	owner := newClientKey(t, "ES256")
	thief := newClientKey(t, "ES256")
	first := w.signInBound(owner)

	_, withoutProof := w.refresh(first.RefreshToken)
	_, withThiefKey := w.refreshWithProof(first.RefreshToken, thief.proofFor(t, w, "POST", dpopTokenURL, nil))

	assert.ErrorIs(t, withoutProof, port.ErrInvalidDPoPProof)
	assert.ErrorIs(t, withThiefKey, port.ErrInvalidDPoPProof)
	stored, err := w.storage.GetRefreshToken(context.Background(), first.RefreshToken)
	require.NoError(t, err)
	assert.False(t, stored.IsUsed, "the token was not spent by the failed attempts")
	_, err = w.refreshWithProof(first.RefreshToken, owner.proofFor(t, w, "POST", dpopTokenURL, nil))
	assert.NoError(t, err, "its owner still refreshes")
}

// A token that was not bound is not bound later by a proof: whoever holds it could otherwise lock the owner out.
func TestDPoP_AnUnboundRefreshTokenStaysUnbound(t *testing.T) {
	w := newRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	key := newClientKey(t, "ES256")

	second, err := w.refreshWithProof(first.RefreshToken, key.proofFor(t, w, "POST", dpopTokenURL, nil))

	require.NoError(t, err)
	assert.Equal(t, "Bearer", second.TokenType)
	assert.Nil(t, cnfOf(t, second.AccessToken))
}

func TestDPoP_AProofForARefreshCannotBeUsedTwice(t *testing.T) {
	w := newRefreshWorld(t)
	key := newClientKey(t, "ES256")
	first := w.signInBound(key)
	proof := key.proofFor(t, w, "POST", dpopTokenURL, nil)
	second, err := w.refreshWithProof(first.RefreshToken, proof)
	require.NoError(t, err)

	_, replay := w.refreshWithProof(second.RefreshToken, proof)

	assert.ErrorIs(t, replay, port.ErrInvalidDPoPProof)
}

// The client credentials grant binds its token to the key too, and has no refresh token.
func TestDPoP_ClientCredentialsTokensAreBoundToo(t *testing.T) {
	w := newRefreshWorld(t)
	w.profile.GrantTypes = append(w.profile.GrantTypes, model.GrantTypeClientCredentials)
	key := newClientKey(t, "ES256")
	exchange := func(proof string) (*model.TokenSetResponse, error) {
		return w.svc.ExchangeClientCredentials(context.Background(), port.ExchangeClientCredentialsCommand{
			TenantID: w.tenant.ID, ClientID: refreshTestClient, DPoPProof: proof,
			Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
		})
	}

	bound, err := exchange(key.proofFor(t, w, "POST", dpopTokenURL, nil))
	require.NoError(t, err)
	plain, err := exchange("")
	require.NoError(t, err)
	_, bad := exchange(key.proofFor(t, w, "GET", dpopTokenURL, nil))

	assert.Equal(t, "DPoP", bound.TokenType)
	assert.Equal(t, w.thumbprintOf(t, key), cnfOf(t, bound.AccessToken)["jkt"])
	assert.Empty(t, bound.RefreshToken)
	assert.Equal(t, "Bearer", plain.TokenType)
	assert.ErrorIs(t, bad, port.ErrInvalidDPoPProof)
}

// ============================================================================
// Protected resource: userinfo
// ============================================================================

// userInfoWorld is a signed-in user whose access token is bound to key (or not bound when key is nil).
func userInfoWorld(t *testing.T, key *clientKey) (*refreshWorld, *model.TokenSetResponse) {
	t.Helper()
	w := newRefreshWorld(t)
	require.NoError(t, w.storage.SaveUserProfile(context.Background(), w.tenant.ID, w.partition.ID, model.UserProfile{
		ID: w.userID, TenantID: w.tenant.ID, PartitionID: w.partition.ID, PreferredUsername: "alice", Email: "alice@example.com",
		LifecycleState: model.LifecycleActivated,
	}))
	if key == nil {
		return w, w.signIn("openid", "email")
	}
	tokens, err := w.signInWithProof(key.proofFor(t, w, "POST", dpopTokenURL, nil), "openid", "email")
	require.NoError(t, err)
	return w, tokens
}

func (w *refreshWorld) userInfo(authorization, proof, method string) (*model.OIDCTokenClaims, error) {
	return w.svc.ProcessUserInfoRequest(context.Background(), port.UserInfoRequestCommand{
		TenantID: w.tenant.ID, AuthorizationHeader: authorization, DPoPProofHeader: proof, HTTPMethod: method,
	})
}

func TestDPoP_ABoundTokenIsHonouredWithAProofOfItsKey(t *testing.T) {
	for _, alg := range []string{"ES256", "EdDSA", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			key := newClientKey(t, alg)
			w, tokens := userInfoWorld(t, &key)
			proof := key.proofFor(t, w, "GET", dpopUserInfoURL, map[string]any{"ath": w.svc.crypto.HashAccessToken(tokens.AccessToken)})

			claims, err := w.userInfo("DPoP "+tokens.AccessToken, proof, "GET")

			require.NoError(t, err)
			assert.Equal(t, w.userID.String(), claims.Subject)
		})
	}
}

// Whoever holds only the token, and not the key, cannot use it.
func TestDPoP_ABoundTokenIsRefusedInEveryOtherWay(t *testing.T) {
	owner := newClientKey(t, "ES256")
	thief := newClientKey(t, "ES256")
	w, tokens := userInfoWorld(t, &owner)
	ath := map[string]any{"ath": w.svc.crypto.HashAccessToken(tokens.AccessToken)}
	otherToken := map[string]any{"ath": w.svc.crypto.HashAccessToken("some-other-token")}

	tests := []struct {
		name          string
		authorization string
		proof         string
		method        string
		want          error
	}{
		{"as a bearer token", "Bearer " + tokens.AccessToken, "", "GET", port.ErrInvalidGrant},
		{"as a bearer token with a proof", "Bearer " + tokens.AccessToken, owner.proofFor(t, w, "GET", dpopUserInfoURL, ath), "GET", port.ErrInvalidGrant},
		{"without a proof", "DPoP " + tokens.AccessToken, "", "GET", port.ErrInvalidDPoPProof},
		{"with a proof of another key", "DPoP " + tokens.AccessToken, thief.proofFor(t, w, "GET", dpopUserInfoURL, ath), "GET", port.ErrInvalidDPoPProof},
		{"with a proof without ath", "DPoP " + tokens.AccessToken, owner.proofFor(t, w, "GET", dpopUserInfoURL, nil), "GET", port.ErrInvalidDPoPProof},
		{"with a proof for another token", "DPoP " + tokens.AccessToken, owner.proofFor(t, w, "GET", dpopUserInfoURL, otherToken), "GET", port.ErrInvalidDPoPProof},
		{"with a proof for another method", "DPoP " + tokens.AccessToken, owner.proofFor(t, w, "POST", dpopUserInfoURL, ath), "GET", port.ErrInvalidDPoPProof},
		{"with a proof for another URL", "DPoP " + tokens.AccessToken, owner.proofFor(t, w, "GET", "https://idp.example.com/other", ath), "GET", port.ErrInvalidDPoPProof},
		{"with a proof made for the token endpoint", "DPoP " + tokens.AccessToken, owner.proofFor(t, w, "GET", dpopTokenURL, ath), "GET", port.ErrInvalidDPoPProof},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := w.userInfo(tc.authorization, tc.proof, tc.method)

			assert.ErrorIs(t, err, tc.want)
			assert.Nil(t, claims)
		})
	}
}

// A request, with its proof, captured on the wire cannot be sent again.
func TestDPoP_AProofAtAResourceCannotBeReplayed(t *testing.T) {
	key := newClientKey(t, "ES256")
	w, tokens := userInfoWorld(t, &key)
	proof := key.proofFor(t, w, "GET", dpopUserInfoURL, map[string]any{"ath": w.svc.crypto.HashAccessToken(tokens.AccessToken)})

	_, first := w.userInfo("DPoP "+tokens.AccessToken, proof, "GET")
	_, replay := w.userInfo("DPoP "+tokens.AccessToken, proof, "GET")

	require.NoError(t, first)
	assert.ErrorIs(t, replay, port.ErrInvalidDPoPProof)
}

// An unbound token cannot be passed off as a bound one, and still works as a bearer token, with or without a stray proof.
func TestDPoP_AnUnboundTokenKeepsWorkingAsABearerToken(t *testing.T) {
	w, tokens := userInfoWorld(t, nil)
	key := newClientKey(t, "ES256")

	_, plain := w.userInfo("Bearer "+tokens.AccessToken, "", "GET")
	_, withStrayProof := w.userInfo("Bearer "+tokens.AccessToken, key.proofFor(t, w, "GET", dpopUserInfoURL, nil), "GET")
	_, asDPoP := w.userInfo("DPoP "+tokens.AccessToken, key.proofFor(t, w, "GET", dpopUserInfoURL, nil), "GET")

	assert.NoError(t, plain)
	assert.NoError(t, withStrayProof)
	assert.ErrorIs(t, asDPoP, port.ErrInvalidDPoPProof, "a token bound to no key is not a DPoP token")
}
