package crypto

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const idpIssuer = "https://idp.example.com"

// idpKeys are the keys of a foreign identity provider, made once for the package: an RSA key takes a moment to generate.
type idpKeys struct {
	rsa      *rsa.PrivateKey
	ec       *ecdsa.PrivateKey
	ed       ed25519.PrivateKey
	stranger *rsa.PrivateKey // a key the provider never published
}

var theIdP = sync.OnceValue(func() idpKeys {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	mustSucceed(err)
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	mustSucceed(err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustSucceed(err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	mustSucceed(err)
	return idpKeys{rsa: rsaKey, ec: ecKey, ed: edKey, stranger: stranger}
})

func mustSucceed(err error) {
	if err != nil {
		panic(err)
	}
}

// jwks is the key set the provider publishes: one key of each family, by the key IDs rsa-1, ec-1 and ed-1.
func (k idpKeys) jwks() []JWKSEntry {
	return []JWKSEntry{
		{Kty: "RSA", Kid: "rsa-1", Use: "sig", Alg: "RS256", N: b64(k.rsa.N.Bytes()), E: b64(big.NewInt(int64(k.rsa.E)).Bytes())},
		{Kty: "EC", Kid: "ec-1", Use: "sig", Alg: "ES256", Crv: "P-256", X: b64(k.ec.X.FillBytes(make([]byte, 32))), Y: b64(k.ec.Y.FillBytes(make([]byte, 32)))},
		{Kty: "OKP", Kid: "ed-1", Use: "sig", Alg: "EdDSA", Crv: "Ed25519", X: b64(k.ed.Public().(ed25519.PublicKey))},
	}
}

// fakeIdP serves a JWKS over TLS, as a federated identity provider does.
type fakeIdP struct {
	*httptest.Server
	entries []JWKSEntry
	status  int    // the status of the answer; 200 when zero
	body    []byte // when set, served instead of the key set
}

func newFakeIdP(t *testing.T, entries []JWKSEntry) *fakeIdP {
	t.Helper()
	f := &fakeIdP{entries: entries}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeIdP) serve(w http.ResponseWriter, _ *http.Request) {
	if f.status != 0 && f.status != http.StatusOK {
		w.WriteHeader(f.status)
		return
	}
	body := f.body
	if body == nil {
		body, _ = json.Marshal(JWKSCluster{Keys: f.entries})
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (f *fakeIdP) jwksURI() string { return f.URL + "/jwks" }

// externalSigner is a signer that trusts the certificate of the fake provider.
func externalSigner(t *testing.T, idp *fakeIdP) *JWTSigner {
	t.Helper()
	signer, err := NewJWTSigner(newMockStorage(), portmock.NewMockClock(time.Now().UTC()), idp.Client(), testMasterKey, "default", "unittest")
	require.NoError(t, err)
	return signer
}

func idTokenClaims() jwt.MapClaims {
	return jwt.MapClaims{"iss": idpIssuer, "sub": "user-1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
}

func claimsWith(extra jwt.MapClaims) jwt.MapClaims {
	claims := idTokenClaims()
	for k, v := range extra {
		claims[k] = v
	}
	return claims
}

// signed signs claims with the method and the key; an empty kid leaves the header without one.
func signed(t *testing.T, method jwt.SigningMethod, kid string, key any, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	out, err := token.SignedString(key)
	require.NoError(t, err)
	return out
}

func TestExternalToken_VerifiesATokenOfEachKeyFamily(t *testing.T) {
	keys := theIdP()
	idp := newFakeIdP(t, keys.jwks())
	signer := externalSigner(t, idp)

	tests := []struct {
		name   string
		method jwt.SigningMethod
		kid    string
		key    any
	}{
		{"RSA", jwt.SigningMethodRS256, "rsa-1", keys.rsa},
		{"elliptic curve", jwt.SigningMethodES256, "ec-1", keys.ec},
		{"Ed25519", jwt.SigningMethodEdDSA, "ed-1", keys.ed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := signed(t, tt.method, tt.kid, tt.key, idTokenClaims())

			claims, err := signer.VerifyExternalTokenWithProvider(context.Background(), token, idp.jwksURI(), idpIssuer)

			require.NoError(t, err)
			assert.Equal(t, "user-1", claims["sub"])
			assert.Equal(t, idpIssuer, claims["iss"])
		})
	}
}

func TestExternalToken_RefusesATokenItCannotTrust(t *testing.T) {
	keys := theIdP()
	idp := newFakeIdP(t, keys.jwks())
	signer := externalSigner(t, idp)
	hmacSecret := []byte("a secret that anyone can know")

	tests := []struct {
		name   string
		token  string
		issuer string // the expected issuer; idpIssuer when empty
		want   string
	}{
		{"an issuer that is not the expected one", signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, idTokenClaims()), "https://other.example.com", "mismatched issuer"},
		{"a token without an issuer", signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, jwt.MapClaims{"sub": "x", "exp": time.Now().Add(time.Hour).Unix()}), "", "mismatched issuer"},
		{"a token without a key ID", signed(t, jwt.SigningMethodRS256, "", keys.rsa, idTokenClaims()), "", "missing 'kid'"},
		{"a key ID the provider does not publish", signed(t, jwt.SigningMethodRS256, "rsa-2", keys.rsa, idTokenClaims()), "", "does not contain key rsa-2"},
		{"a signature made with another key under a published key ID", signed(t, jwt.SigningMethodRS256, "rsa-1", keys.stranger, idTokenClaims()), "", "asymmetric verification failed"},
		{"an expired token", signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, claimsWith(jwt.MapClaims{"exp": time.Now().Add(-time.Minute).Unix()})), "", "expired"},
		{"a token that is not valid yet", signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, claimsWith(jwt.MapClaims{"nbf": time.Now().Add(time.Hour).Unix()})), "", "not valid yet"},
		{"an HMAC token under the key ID of an RSA key", signed(t, jwt.SigningMethodHS256, "rsa-1", hmacSecret, idTokenClaims()), "", "algorithm family mismatch HS256"},
		{"an elliptic curve token under the key ID of an RSA key", signed(t, jwt.SigningMethodES256, "rsa-1", keys.ec, idTokenClaims()), "", "algorithm family mismatch ES256"},
		{"an RSA token under the key ID of an elliptic curve key", signed(t, jwt.SigningMethodRS256, "ec-1", keys.rsa, idTokenClaims()), "", "algorithm family mismatch RS256"},
		{"an elliptic curve token under the key ID of an Ed25519 key", signed(t, jwt.SigningMethodES256, "ed-1", keys.ec, idTokenClaims()), "", "algorithm family mismatch ES256"},
		{"an unsigned token under the key ID of an RSA key", signed(t, jwt.SigningMethodNone, "rsa-1", jwt.UnsafeAllowNoneSignatureType, idTokenClaims()), "", "algorithm family mismatch none"},
		{"an unsigned token under the key ID of an Ed25519 key", signed(t, jwt.SigningMethodNone, "ed-1", jwt.UnsafeAllowNoneSignatureType, idTokenClaims()), "", "algorithm family mismatch none"},
		{"text that is not a token", "this.is.not-a-token", "", "asymmetric verification failed"},
		{"a token over the length limit", strings.Repeat("a", 8193), "", "exceeds safe execution threshold"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := tt.issuer
			if issuer == "" {
				issuer = idpIssuer
			}

			claims, err := signer.VerifyExternalTokenWithProvider(context.Background(), tt.token, idp.jwksURI(), issuer)

			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
			assert.Nil(t, claims, "nothing of a refused token is returned")
		})
	}
}

func TestExternalToken_RefusesAPublishedKeyThatIsBroken(t *testing.T) {
	keys := theIdP()
	short := b64(make([]byte, 16))
	offCurve := b64(bytes.Repeat([]byte{1}, 32))

	tests := []struct {
		name   string
		kid    string
		method jwt.SigningMethod
		key    any
		damage func(*JWKSEntry)
		want   string
	}{
		{"an RSA modulus that is not base64", "rsa-1", jwt.SigningMethodRS256, keys.rsa, func(e *JWKSEntry) { e.N = "!!!" }, "corrupted key public coordinates"},
		{"an RSA exponent that is not base64", "rsa-1", jwt.SigningMethodRS256, keys.rsa, func(e *JWKSEntry) { e.E = "!!!" }, "corrupted key public coordinates"},
		{"an elliptic curve coordinate that is not base64", "ec-1", jwt.SigningMethodES256, keys.ec, func(e *JWKSEntry) { e.X = "!!!" }, "corrupted elliptic curve"},
		{"a curve other than P-256", "ec-1", jwt.SigningMethodES256, keys.ec, func(e *JWKSEntry) { e.Crv = "P-384" }, "unsupported elliptic curve profile P-384"},
		{"a point that is not on the curve", "ec-1", jwt.SigningMethodES256, keys.ec, func(e *JWKSEntry) { e.Y = offCurve }, "asymmetric verification failed"},
		{"an Ed25519 key of another curve", "ed-1", jwt.SigningMethodEdDSA, keys.ed, func(e *JWKSEntry) { e.Crv = "Ed448" }, "unsupported OKP curve"},
		{"an Ed25519 key that is not base64", "ed-1", jwt.SigningMethodEdDSA, keys.ed, func(e *JWKSEntry) { e.X = "!!!" }, "corrupted Ed25519 public key"},
		{"an Ed25519 key of the wrong length", "ed-1", jwt.SigningMethodEdDSA, keys.ed, func(e *JWKSEntry) { e.X = short }, "has 32 bytes, got 16"},
		{"a key family it does not know", "rsa-1", jwt.SigningMethodRS256, keys.rsa, func(e *JWKSEntry) { e.Kty = "oct" }, "unsupported key family format oct"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := keys.jwks()
			for i := range entries {
				if entries[i].Kid == tt.kid {
					tt.damage(&entries[i])
				}
			}
			idp := newFakeIdP(t, entries)
			token := signed(t, tt.method, tt.kid, tt.key, idTokenClaims())

			_, err := externalSigner(t, idp).VerifyExternalTokenWithProvider(context.Background(), token, idp.jwksURI(), idpIssuer)

			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

// A provider may leave the leading zero bytes off a coordinate; the key it names must still be the same key.
func TestExternalToken_ACoordinateWithLeadingZeroBytesStillVerifies(t *testing.T) {
	var key *ecdsa.PrivateKey
	for key == nil || (len(key.X.Bytes()) == 32 && len(key.Y.Bytes()) == 32) {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
	}
	entry := JWKSEntry{Kty: "EC", Kid: "short", Crv: "P-256", X: b64(key.X.Bytes()), Y: b64(key.Y.Bytes())}
	idp := newFakeIdP(t, []JWKSEntry{entry})

	_, err := externalSigner(t, idp).VerifyExternalTokenWithProvider(context.Background(),
		signed(t, jwt.SigningMethodES256, "short", key, idTokenClaims()), idp.jwksURI(), idpIssuer)

	assert.NoError(t, err)
}

// oversizedKeySet is a key set that is valid JSON and holds every key of the provider, followed by a little more than the
// megabyte the signer reads at most. Read whole, it would verify a token; so a refusal can only come from the size.
func oversizedKeySet(t *testing.T, entries []JWKSEntry) []byte {
	t.Helper()
	keys, err := json.Marshal(entries)
	require.NoError(t, err)
	return []byte(`{"keys":` + string(keys) + `,"pad":"` + strings.Repeat("a", 1<<20+1024) + `"}`)
}

func TestExternalToken_RefusesAKeyEndpointItCannotUse(t *testing.T) {
	keys := theIdP()
	token := signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, idTokenClaims())
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(JWKSCluster{Keys: keys.jwks()})
	}))
	t.Cleanup(plain.Close)
	down := newFakeIdP(t, keys.jwks())
	downURI := down.jwksURI()
	down.Close()

	tests := []struct {
		name   string
		appEnv string
		status int
		body   []byte
		uri    func(idp *fakeIdP) string
		want   string
	}{
		{"an address without a scheme", "unittest", 0, nil, func(*fakeIdP) string { return "idp.example.com/jwks" }, "missing valid scheme"},
		{"an address with another scheme", "unittest", 0, nil, func(*fakeIdP) string { return "ftp://idp.example.com/jwks" }, "missing valid scheme"},
		{"plain http outside the local profile", "unittest", 0, nil, func(*fakeIdP) string { return plain.URL + "/jwks" }, "rejected target scheme"},
		{"an address that is not a URL", "unittest", 0, nil, func(*fakeIdP) string { return "https://idp.example.com/\x7f" }, "failed resolving trusted token keys"},
		{"an endpoint that is down", "unittest", 0, nil, func(*fakeIdP) string { return downURI }, "connection tracking failed"},
		{"an endpoint that answers with an error", "unittest", http.StatusInternalServerError, nil, func(f *fakeIdP) string { return f.jwksURI() }, "invalid status code: 500"},
		{"an answer that is not a key set", "unittest", 0, []byte("<html>not json</html>"), func(f *fakeIdP) string { return f.jwksURI() }, "failed parsing"},
		{"an answer over the size limit", "unittest", 0, oversizedKeySet(t, keys.jwks()), func(f *fakeIdP) string { return f.jwksURI() }, "failed parsing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := newFakeIdP(t, keys.jwks())
			idp.status, idp.body = tt.status, tt.body
			signer, err := NewJWTSigner(newMockStorage(), portmock.NewMockClock(time.Now().UTC()), idp.Client(), testMasterKey, "default", tt.appEnv)
			require.NoError(t, err)

			_, err = signer.VerifyExternalTokenWithProvider(context.Background(), token, tt.uri(idp), idpIssuer)

			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

// The local profile exists for development, where a provider may run on plain http.
func TestExternalToken_ThePlainHTTPOfTheLocalProfileIsAllowed(t *testing.T) {
	keys := theIdP()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(JWKSCluster{Keys: keys.jwks()})
	}))
	t.Cleanup(plain.Close)
	signer, err := NewJWTSigner(newMockStorage(), portmock.NewMockClock(time.Now().UTC()), plain.Client(), testMasterKey, "default", "local")
	require.NoError(t, err)

	_, err = signer.VerifyExternalTokenWithProvider(context.Background(),
		signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, idTokenClaims()), plain.URL+"/jwks", idpIssuer)

	assert.NoError(t, err)
}

func TestExternalToken_ParsesTheClaimsOfAVerifiedToken(t *testing.T) {
	keys := theIdP()
	idp := newFakeIdP(t, keys.jwks())
	signer := externalSigner(t, idp)
	parse := func(claims jwt.MapClaims) (*model.ExternalTokenClaims, error) {
		return signer.ParseAndVerifyExternalToken(context.Background(), signed(t, jwt.SigningMethodES256, "ec-1", keys.ec, claims), idp.jwksURI(), idpIssuer)
	}

	full, err := parse(claimsWith(jwt.MapClaims{"email": "a@example.com", "email_verified": true, "acr": "aal2", "amr": []string{"pwd", "otp"}}))
	require.NoError(t, err)
	assert.Equal(t, &model.ExternalTokenClaims{Issuer: idpIssuer, Subject: "user-1", Email: "a@example.com", EmailVerified: true, ACR: "aal2", AMR: []string{"pwd", "otp"}}, full)

	bare, err := parse(idTokenClaims())
	require.NoError(t, err)
	assert.Equal(t, &model.ExternalTokenClaims{Issuer: idpIssuer, Subject: "user-1"}, bare, "what the token does not say stays empty")

	odd, err := parse(claimsWith(jwt.MapClaims{"email_verified": "yes", "amr": []any{"pwd", 7, nil, "otp"}}))
	require.NoError(t, err)
	assert.False(t, odd.EmailVerified, "a value of another type is not taken for true")
	assert.Equal(t, []string{"pwd", "otp"}, odd.AMR, "the entries that are not text are dropped")

	notList, err := parse(claimsWith(jwt.MapClaims{"amr": "pwd"}))
	require.NoError(t, err)
	assert.Empty(t, notList.AMR)

	_, err = signer.ParseAndVerifyExternalToken(context.Background(), signed(t, jwt.SigningMethodES256, "ec-1", keys.ec, idTokenClaims()), idp.jwksURI(), "https://other.example.com")
	assert.ErrorContains(t, err, "mismatched issuer", "a token that does not verify gives no claims")
}

const statementTenant = "test-tenant.com"

// statementWorld is a signer with a tenant that signs software statements, and the tenant as the registration endpoint
// sees it.
type statementWorld struct {
	signer *JWTSigner
	clock  *portmock.MockClock
	tenant *model.Tenant
}

func newStatementWorld(t *testing.T) *statementWorld {
	t.Helper()
	signer, base, clock := signerWithClock(t)
	return &statementWorld{signer: signer, clock: clock, tenant: base.tenants[statementTenant]}
}

func (w *statementWorld) claims() model.SoftwareStatementClaims {
	return model.SoftwareStatementClaims{
		SoftwareID: "app-1", SoftwareVersion: "1.2", ClientName: "App", Subject: "owner-1",
		RedirectURIs: []string{"https://app.example.com/cb"}, PostLogoutRedirectURIs: []string{"https://app.example.com/bye"},
		Scopes: []string{"openid", "profile"},
	}
}

// sign issues a statement for this tenant, valid from now for an hour, unless the times are given.
func (w *statementWorld) sign(t *testing.T, claims model.SoftwareStatementClaims, notBefore time.Time) string {
	t.Helper()
	now := w.clock.Now()
	out, err := w.signer.SignSoftwareStatement(context.Background(), statementTenant, w.tenant.GetBaseURI(), claims, now, now.Add(time.Hour), notBefore)
	require.NoError(t, err)
	return out
}

func (w *statementWorld) verify(statement string) (*model.SoftwareStatementClaims, error) {
	return w.signer.DecodeAndVerifySoftwareStatement(context.Background(), w.tenant, statement)
}

func TestSoftwareStatement_ASignedStatementVerifiesAndCarriesItsClaims(t *testing.T) {
	w := newStatementWorld(t)

	got, err := w.verify(w.sign(t, w.claims(), time.Time{}))

	require.NoError(t, err)
	assert.Equal(t, statementTenant, got.Issuer)
	assert.Equal(t, []string{w.tenant.GetBaseURI()}, got.Audience)
	assert.Equal(t, "app-1", got.SoftwareID)
	assert.Equal(t, "1.2", got.SoftwareVersion)
	assert.Equal(t, "App", got.ClientName)
	assert.Equal(t, "owner-1", got.Subject)
	assert.Equal(t, []string{"https://app.example.com/cb"}, got.RedirectURIs)
	assert.Equal(t, []string{"https://app.example.com/bye"}, got.PostLogoutRedirectURIs)
	assert.Equal(t, []string{"openid", "profile"}, got.Scopes)
	assert.NotEmpty(t, got.TokenID, "every statement has an ID of its own")
}

func TestSoftwareStatement_IsSignedWithTheES256KeyOfTheTenant(t *testing.T) {
	w := newStatementWorld(t)

	header := headerOf(t, w.sign(t, w.claims(), time.Time{}))

	assert.Equal(t, "ES256", header["alg"])
	assert.Equal(t, "JWT", header["typ"])
	jwks, err := w.signer.JWKSForTenant(context.Background(), statementTenant, "https")
	require.NoError(t, err)
	assert.Contains(t, kidsOf(jwks), header["kid"], "the key that signed is one the tenant publishes")
}

func TestSoftwareStatement_LeavesOutTheClaimsItWasNotGiven(t *testing.T) {
	w := newStatementWorld(t)
	only := model.SoftwareStatementClaims{SoftwareID: "app-1"}

	parsed, _, err := jwt.NewParser().ParseUnverified(w.sign(t, only, time.Time{}), jwt.MapClaims{})

	require.NoError(t, err)
	claims := parsed.Claims.(jwt.MapClaims)
	for _, absent := range []string{"nbf", "client_name", "sub", "redirect_uris", "post_logout_redirect_uris", "scopes"} {
		assert.NotContains(t, claims, absent, "no empty %s is written", absent)
	}
	assert.Contains(t, claims, "jti")
	assert.Contains(t, claims, "software_id")
}

func TestSoftwareStatement_CannotBeSignedForATenantThatDoesNotExist(t *testing.T) {
	w := newStatementWorld(t)
	w.signer.storage = failingTenantStorage{w.signer.storage}

	_, err := w.signer.SignSoftwareStatement(context.Background(), "nobody.example.com", "aud", w.claims(), time.Now(), time.Now().Add(time.Hour), time.Time{})

	assert.ErrorContains(t, err, "sign software statement failed")
}

// failingTenantStorage knows no tenant.
type failingTenantStorage struct{ Storage }

func (failingTenantStorage) ResolveTenantByDomain(context.Context, string) (*model.Tenant, error) {
	return nil, errors.New("tenant not found")
}

// forged signs a statement with a key that is not the tenant's, under the key ID of one that is.
func (w *statementWorld) forged(t *testing.T, method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
	t.Helper()
	jwks, err := w.signer.JWKSForTenant(context.Background(), statementTenant, "https")
	require.NoError(t, err)
	var kid string
	for _, jwk := range jwks {
		if jwk["kty"] == "EC" {
			kid, _ = jwk["kid"].(string)
		}
	}
	require.NotEmpty(t, kid)
	return signed(t, method, kid, key, claims)
}

func (w *statementWorld) statementClaims(extra jwt.MapClaims) jwt.MapClaims {
	claims := jwt.MapClaims{
		"iss": statementTenant, "aud": []string{w.tenant.GetBaseURI()}, "software_id": "app-1",
		"iat": w.clock.Now().Unix(), "exp": w.clock.Now().Add(time.Hour).Unix(),
	}
	for k, v := range extra {
		claims[k] = v
	}
	return claims
}

func TestSoftwareStatement_RefusesWhatIsNotAStatementForThisTenant(t *testing.T) {
	w := newStatementWorld(t)
	keys := theIdP()
	other := newStatementWorld(t)
	other.tenant = &model.Tenant{Domain: "other.example.com", Scheme: "https"}
	elsewhere := other.sign(t, other.claims(), time.Time{})
	noAudience := w.statementClaims(nil)
	delete(noAudience, "aud")

	tests := []struct {
		name  string
		token string
		want  string
	}{
		{"nothing", "", "token string parameter is missing"},
		{"text that is not a token", "not.a.token", "structural token decoding failed"},
		{"a statement without a key ID", signed(t, jwt.SigningMethodES256, "", keys.ec, w.statementClaims(nil)), "missing mandatory 'kid'"},
		{"a statement without an audience", w.forged(t, jwt.SigningMethodES256, keys.ec, noAudience), "missing mandatory 'aud'"},
		{"a statement made for another tenant", elsewhere, "mismatched audience"},
		{"a statement for another audience", w.forged(t, jwt.SigningMethodES256, keys.ec, w.statementClaims(jwt.MapClaims{"aud": []string{"https://other.example.com"}})), "mismatched audience"},
		{"a statement with a key ID the tenant does not publish", signed(t, jwt.SigningMethodES256, "kid-unknown", keys.ec, w.statementClaims(nil)), "unable to locate key ID 'kid-unknown'"},
		{"a statement signed with a key that is not the tenant's", w.forged(t, jwt.SigningMethodES256, keys.ec, w.statementClaims(nil)), "validation failed"},
		{"a statement of an algorithm that is not allowed", w.forged(t, jwt.SigningMethodHS256, []byte("shared secret"), w.statementClaims(nil)), "unexpected dynamic registration signature method"},
		{"an unsigned statement", w.forged(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, w.statementClaims(nil)), "unexpected dynamic registration signature method"},
		{"an expired statement", w.forged(t, jwt.SigningMethodES256, keys.ec, w.statementClaims(jwt.MapClaims{"exp": w.clock.Now().Add(-time.Minute).Unix()})), "validation failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := w.verify(tt.token)

			require.Error(t, err)
			assert.ErrorContains(t, err, tt.want)
			assert.Nil(t, got)
		})
	}
}

func TestSoftwareStatement_ANotBeforeTimeIsHonoured(t *testing.T) {
	w := newStatementWorld(t)
	in10Minutes := w.clock.Now().Add(10 * time.Minute)
	statement := w.sign(t, w.claims(), in10Minutes)

	parsed, _, err := jwt.NewParser().ParseUnverified(statement, jwt.MapClaims{})
	require.NoError(t, err)
	assert.Contains(t, parsed.Claims, "nbf", "a statement given a start time carries it")

	// a statement that is not valid yet is refused, by the clock the library reads (which is the real one)
	future := w.sign(t, w.claims(), time.Now().Add(time.Hour))
	_, err = w.verify(future)
	assert.ErrorContains(t, err, "validation failed")
}

// keyringFailingStorage cannot give the tenant its keys: it reads no tenant and has none stored.
type keyringFailingStorage struct {
	Storage
	domain string
	fails  bool
}

func (s *keyringFailingStorage) ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error) {
	if s.fails && domain == s.domain {
		return nil, errors.New("database down")
	}
	return s.Storage.ResolveTenantByDomain(ctx, domain)
}

func TestSoftwareStatement_ATenantWhoseKeysCannotBeReadIssuesAndVerifiesNothing(t *testing.T) {
	w := newStatementWorld(t)
	statement := w.sign(t, w.claims(), time.Time{})

	// a fresh node, which has no keys in memory, over a storage that cannot be read
	broken := &keyringFailingStorage{Storage: w.signer.storage, domain: statementTenant, fails: true}
	signer, err := NewJWTSigner(broken, w.clock, http.DefaultClient, testMasterKey, "default", "unittest")
	require.NoError(t, err)

	_, err = signer.DecodeAndVerifySoftwareStatement(context.Background(), w.tenant, statement)
	assert.ErrorContains(t, err, "failed resolving tenant keyset footprint")

	broken.fails = false
	_, err = signer.DecodeAndVerifySoftwareStatement(context.Background(), w.tenant, statement)
	assert.NoError(t, err, "and it verifies once the storage answers")
}

// The key set of a provider that stops answering half way through is not a key set.
func TestExternalToken_AnAnswerThatBreaksOffIsRefused(t *testing.T) {
	keys := theIdP()
	cut := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100000")
		_, _ = w.Write([]byte(`{"keys":[`))
	}))
	t.Cleanup(cut.Close)
	signer, err := NewJWTSigner(newMockStorage(), portmock.NewMockClock(time.Now().UTC()), cut.Client(), testMasterKey, "default", "unittest")
	require.NoError(t, err)

	_, err = signer.VerifyExternalTokenWithProvider(context.Background(),
		signed(t, jwt.SigningMethodRS256, "rsa-1", keys.rsa, idTokenClaims()), cut.URL+"/jwks", idpIssuer)

	assert.ErrorContains(t, err, "failed reading safe remote byte stream")
}
