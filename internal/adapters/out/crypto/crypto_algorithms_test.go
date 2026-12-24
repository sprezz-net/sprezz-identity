package crypto

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signerWithStorage is a signer over a fresh in-memory test storage, for tests that look at what it stores.
func signerWithStorage(t *testing.T) (*JWTSigner, *mockStorage) {
	t.Helper()
	signer, base, _ := signerWithClock(t)
	return signer, base
}

// signerWithClock is signerWithStorage that also returns the clock, for tests that rotate: the key ID carries the time
// of its creation, so a rotation needs the clock to have moved.
func signerWithClock(t *testing.T) (*JWTSigner, *mockStorage, *portmock.MockClock) {
	t.Helper()
	base := newMockStorage()
	clock := portmock.NewMockClock(time.Now().UTC())
	signer, err := NewJWTSigner(base, clock, http.DefaultClient, testMasterKey, "test-tenant.com", "unittest")
	require.NoError(t, err)
	return signer, base, clock
}

func accessClaims() model.TokenClaims {
	return model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{
		TokenID: "t1", Issuer: "https://test-tenant.com", TenantID: uuid.New(), Subject: "user-1", ClientID: "c1",
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}}
}

func headerOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	require.NoError(t, err)
	return parsed.Header
}

func TestJWTSigner_EdDSA_SignsAndVerifiesAnAccessToken(t *testing.T) {
	signer, _ := signerWithStorage(t)

	token, err := signer.SignAccessToken(context.Background(), accessClaims(), model.AlgEdDSA)

	require.NoError(t, err)
	header := headerOf(t, token)
	assert.Equal(t, "EdDSA", header["alg"], "the token says what it is signed with")
	assert.Equal(t, "at+jwt", header["typ"])
	claims, err := signer.VerifyToken(token)
	require.NoError(t, err)
	assert.Equal(t, "t1", claims["jti"])
}

func TestJWTSigner_EdDSA_SignsAnIDTokenThatIsAcceptedAsALogoutHint(t *testing.T) {
	signer, _ := signerWithStorage(t)
	claims := model.OIDCTokenClaims{BaseTokenClaims: model.BaseTokenClaims{
		Issuer: "https://test-tenant.com", Subject: "user-1", ExpiresAt: time.Now().Add(-time.Hour).Unix(), IssuedAt: time.Now().Add(-2 * time.Hour).Unix(),
	}, Audience: "c1"}

	token, err := signer.SignIDToken(context.Background(), claims, []string{"openid"}, model.AlgEdDSA)

	require.NoError(t, err)
	assert.Equal(t, "EdDSA", headerOf(t, token)["alg"])
	_, err = signer.VerifyLogoutHint(token)
	assert.NoError(t, err, "an expired EdDSA ID token still identifies the session at sign-out")
	_, err = signer.VerifyToken(token)
	assert.Error(t, err, "but it is not accepted as a live token")
}

func TestJWTSigner_EdDSA_SignsALogoutToken(t *testing.T) {
	signer, _ := signerWithStorage(t)

	token, err := signer.SignLogoutToken(context.Background(), model.LogoutTokenClaims{
		TokenID: "l1", Issuer: "https://test-tenant.com", Subject: "u", Audience: "c1", IssuedAt: time.Now().Unix(),
		Events: map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}, model.AlgEdDSA)

	require.NoError(t, err)
	assert.Equal(t, "EdDSA", headerOf(t, token)["alg"])
	assert.Equal(t, "logout+jwt", headerOf(t, token)["typ"])
}

// The published key is what a relying party verifies with: an OKP key of curve Ed25519 whose x is the public key.
func TestJWTSigner_EdDSA_PublishesAnOKPKeyThatVerifiesTheToken(t *testing.T) {
	ctx := context.Background()
	signer, _ := signerWithStorage(t)
	token, err := signer.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)

	jwks, err := signer.JWKSForTenant(ctx, "test-tenant.com", "https")

	require.NoError(t, err)
	var okp map[string]any
	for _, k := range jwks {
		if k["kty"] == "OKP" {
			okp = k
		}
	}
	require.NotNil(t, okp, "the key set has an OKP key")
	assert.Equal(t, "Ed25519", okp["crv"])
	assert.Equal(t, "EdDSA", okp["alg"])
	assert.Equal(t, "sig", okp["use"])
	assert.Equal(t, headerOf(t, token)["kid"], okp["kid"], "the token names the published key")

	x, err := base64.RawURLEncoding.DecodeString(okp["x"].(string))
	require.NoError(t, err)
	require.Len(t, x, ed25519.PublicKeySize)
	_, err = jwt.Parse(token, func(*jwt.Token) (any, error) { return ed25519.PublicKey(x), nil }, jwt.WithValidMethods([]string{"EdDSA"}))
	assert.NoError(t, err, "a relying party that builds the key from the JWK verifies the token")
}

// A key that is not an Ed25519 key of the right size is refused when the key set is read, with a clear error.
func TestParseEd25519PublicKey(t *testing.T) {
	good := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	tests := map[string]struct {
		crv, x  string
		wantErr string
	}{
		"a valid key":   {"Ed25519", good, ""},
		"another curve": {"Ed448", good, "unsupported OKP curve"},
		"not base64":    {"Ed25519", "!!!", "corrupted"},
		"too short":     {"Ed25519", base64.RawURLEncoding.EncodeToString([]byte("short")), "32 bytes"},
		"too long":      {"Ed25519", base64.RawURLEncoding.EncodeToString(make([]byte, 33)), "32 bytes"},
		"no curve":      {"", good, "unsupported OKP curve"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			key, err := parseEd25519PublicKey(tc.crv, tc.x)

			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Len(t, key, ed25519.PublicKeySize)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// An EdDSA token is checked against an Ed25519 key only: a token that names a key of another family is refused, in both
// directions, so a key of one algorithm can never be used to verify a token of another.
func TestJWTSigner_EdDSA_AKeyOfAnotherFamilyDoesNotVerifyIt(t *testing.T) {
	ctx := context.Background()
	signer, _ := signerWithStorage(t)
	eddsaToken, err := signer.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	rsaToken, err := signer.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	require.NoError(t, err)
	rsaKid := headerOf(t, rsaToken)["kid"].(string)
	eddsaKid := headerOf(t, eddsaToken)["kid"].(string)

	// keep the payload and the signature, and point the header at the key of the other family
	retarget := func(token, kid string) string {
		parts := strings.Split(token, ".")
		require.Len(t, parts, 3)
		header := headerOf(t, token)
		header["kid"] = kid
		raw, err := json.Marshal(header)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw) + "." + parts[1] + "." + parts[2]
	}

	_, err = signer.VerifyToken(retarget(eddsaToken, rsaKid))
	assert.Error(t, err, "an EdDSA token that names the RSA key")
	_, err = signer.VerifyToken(retarget(rsaToken, eddsaKid))
	assert.Error(t, err, "an RSA token that names the Ed25519 key")
}

// A keyring that has no active key of an algorithm cannot sign with it, and the answer is an error: not a token that is
// signed with another key and carries another algorithm in its header. (A tenant that lacks a key when its keyring
// loads is given one; this is the keyring that is already loaded without it.)
func TestJWTSigner_AKeyringWithoutAKeyOfTheAlgorithmCannotSignWithIt(t *testing.T) {
	ctx := context.Background()
	signer, _ := signerWithStorage(t)
	keyring, err := signer.getOrCreateKeyring(ctx, "test-tenant.com", "https://test-tenant.com")
	require.NoError(t, err)
	signer.mu.Lock()
	delete(keyring.ActiveKids, model.AlgEdDSA)
	signer.mu.Unlock()

	_, err = signer.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no active EdDSA signing key")
	_, err = signer.SignAccessToken(ctx, accessClaims(), model.AlgRS256)
	assert.NoError(t, err, "the other algorithms are not affected")
}

// The supported list, the signer and the published keys have to agree, so an algorithm cannot be offered in a profile or in
// the discovery document without the server being able to sign with it.
func TestJWTSigner_EverySupportedAlgorithmSignsAndVerifies(t *testing.T) {
	ctx := context.Background()
	signer, _ := signerWithStorage(t)
	for _, alg := range model.SupportedSignatureAlgorithms() {
		t.Run(string(alg), func(t *testing.T) {
			access, err := signer.SignAccessToken(ctx, accessClaims(), alg)
			require.NoError(t, err)
			assert.Equal(t, string(alg), headerOf(t, access)["alg"])
			_, err = signer.VerifyToken(access)
			assert.NoError(t, err)

			id, err := signer.SignIDToken(ctx, model.OIDCTokenClaims{BaseTokenClaims: model.BaseTokenClaims{Issuer: "https://test-tenant.com", Subject: "u"}, Audience: "c"}, []string{"openid"}, alg)
			require.NoError(t, err)
			assert.Equal(t, string(alg), headerOf(t, id)["alg"])
		})
	}
}

func TestJWTSigner_AnAlgorithmThatIsNotSupportedIsRefusedNotSignedWithAnotherOne(t *testing.T) {
	signer, _ := signerWithStorage(t)

	for _, alg := range []model.SignatureAlgorithm{"HS256", "none", "PS256", ""} {
		_, err := signer.SignAccessToken(context.Background(), accessClaims(), alg)
		assert.Error(t, err, "algorithm %q", alg)
	}
}

// A rotation replaces the Ed25519 key like the others, and the demoted one keeps verifying what it signed.
func TestJWTSigner_EdDSA_SurvivesARotation(t *testing.T) {
	ctx := context.Background()
	w := newRotationWorld(t)
	before, err := w.signer.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain()

	after, err := w.signer.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	assert.NotEqual(t, headerOf(t, before)["kid"], headerOf(t, after)["kid"], "the rotation made a new Ed25519 key")
	_, err = w.signer.VerifyToken(before)
	assert.NoError(t, err, "the demoted key still verifies what it signed")
	_, err = w.signer.VerifyToken(after)
	assert.NoError(t, err)
}

// A node that loads the keys from storage, as a second node or a restart does, signs and verifies EdDSA too: the private
// key survives the wrap, the storage and the PKCS#8 round trip, and both nodes use the same key.
func TestJWTSigner_EdDSA_KeysSurviveStorage(t *testing.T) {
	ctx := context.Background()
	first, base := signerWithStorage(t)
	token, err := first.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	second, err := NewJWTSigner(base, portmock.NewMockClock(time.Now().UTC()), http.DefaultClient, testMasterKey, "test-tenant.com", "unittest")
	require.NoError(t, err)
	_, err = second.JWKSForTenant(ctx, "test-tenant.com", "https") // loads the keyring from storage
	require.NoError(t, err)

	_, err = second.VerifyToken(token)
	assert.NoError(t, err, "a second node verifies what the first one signed")
	own, err := second.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	require.NoError(t, err)
	assert.Equal(t, headerOf(t, token)["kid"], headerOf(t, own)["kid"], "both nodes sign with the same key")
	_, err = first.VerifyToken(own)
	assert.NoError(t, err)
}

// withoutAlgorithm removes the keys of an algorithm from storage, which is how a tenant created before the algorithm was
// supported looks: it has keys, and none of this algorithm.
func withoutAlgorithm(base *mockStorage, tenantID uuid.UUID, alg model.SignatureAlgorithm) {
	var kept []model.SigningKey
	for _, k := range base.keys[tenantID] {
		if k.Algorithm != string(alg) {
			kept = append(kept, k)
		}
	}
	base.keys[tenantID] = kept
}

// A tenant that was created before EdDSA was supported has an RSA and an EC key and nothing else. When its keys load, the
// missing key is created, so a profile that asks for EdDSA works at once instead of failing until the next rotation.
func TestJWTSigner_EdDSA_AnExistingTenantGetsItsMissingKeyWhenItsKeysLoad(t *testing.T) {
	ctx := context.Background()
	first, base := signerWithStorage(t)
	_, err := first.JWKSForTenant(ctx, "test-tenant.com", "https")
	require.NoError(t, err)
	tenantID := base.tenants["test-tenant.com"].ID
	withoutAlgorithm(base, tenantID, model.AlgEdDSA)
	require.Len(t, base.keys[tenantID], 2, "the tenant has the keys it had before")
	second, err := NewJWTSigner(base, portmock.NewMockClock(time.Now().UTC()), http.DefaultClient, testMasterKey, "test-tenant.com", "unittest")
	require.NoError(t, err)

	token, err := second.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)

	require.NoError(t, err)
	assert.Equal(t, "EdDSA", headerOf(t, token)["alg"])
	assert.Len(t, base.keys[tenantID], 3, "one key was added, the others were not replaced")
	for _, alg := range []model.SignatureAlgorithm{model.AlgRS256, model.AlgES256} {
		assert.Len(t, keysOf(base.keys[tenantID], alg), 1, "the %s key is still the only one", alg)
	}
}

func keysOf(keys []model.SigningKey, alg model.SignatureAlgorithm) []model.SigningKey {
	var out []model.SigningKey
	for _, k := range keys {
		if k.Algorithm == string(alg) {
			out = append(out, k)
		}
	}
	return out
}

// Two nodes that load the same old tenant both create the missing key. Storage keeps one, and both end up signing with it.
func TestJWTSigner_EdDSA_TwoNodesCompletingTheSameTenantEndUpWithOneKey(t *testing.T) {
	ctx := context.Background()
	first, base := signerWithStorage(t)
	_, err := first.JWKSForTenant(ctx, "test-tenant.com", "https")
	require.NoError(t, err)
	tenantID := base.tenants["test-tenant.com"].ID
	withoutAlgorithm(base, tenantID, model.AlgEdDSA)
	nodeA, err := NewJWTSigner(base, portmock.NewMockClock(time.Now().UTC()), http.DefaultClient, testMasterKey, "test-tenant.com", "unittest")
	require.NoError(t, err)
	nodeB, err := NewJWTSigner(base, portmock.NewMockClock(time.Now().UTC().Add(time.Second)), http.DefaultClient, testMasterKey, "test-tenant.com", "unittest")
	require.NoError(t, err)

	tokenA, errA := nodeA.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)
	tokenB, errB := nodeB.SignAccessToken(ctx, accessClaims(), model.AlgEdDSA)

	require.NoError(t, errA)
	require.NoError(t, errB)
	assert.Len(t, keysOf(base.keys[tenantID], model.AlgEdDSA), 1, "storage holds one Ed25519 key")
	assert.Equal(t, headerOf(t, tokenA)["kid"], headerOf(t, tokenB)["kid"], "both nodes sign with the same one")
}

func TestMissingAlgorithms(t *testing.T) {
	all := model.SupportedSignatureAlgorithms()
	keys := func(algs ...model.SignatureAlgorithm) []model.SigningKey {
		var out []model.SigningKey
		for _, a := range algs {
			out = append(out, model.SigningKey{Algorithm: string(a)})
		}
		return out
	}

	assert.Empty(t, missingAlgorithms(keys(all...)), "a complete tenant lacks nothing")
	assert.Equal(t, []model.SignatureAlgorithm{model.AlgEdDSA}, missingAlgorithms(keys(model.AlgRS256, model.AlgES256)))
	assert.Equal(t, all, missingAlgorithms(nil))
}
