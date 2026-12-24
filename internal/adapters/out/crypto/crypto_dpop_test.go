package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// Vectors from the RFCs
// ============================================================================

// The example DPoP proof of RFC 9449 section 4.1 (figure 2): ES256, with the key in its header. It is a vector from the
// RFC, not made by this code, and years old: the age of a proof is not judged here.
const rfc9449ExampleProof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19." +
	"eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ." +
	"2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg"

func TestDPoP_TheExampleProofOfRFC9449Verifies(t *testing.T) {
	proof, err := newTestSigner(t).VerifyDPoPProof(rfc9449ExampleProof)

	require.NoError(t, err)
	assert.Equal(t, "-BwC3ESc6acc2lTc", proof.TokenID)
	assert.Equal(t, "POST", proof.Method)
	assert.Equal(t, "https://server.example.com/token", proof.URL)
	assert.Equal(t, int64(1562262616), proof.IssuedAt.Unix())
	assert.Empty(t, proof.AccessTokenHash)
	// The thumbprint the RFC gives for this key (section 6.1).
	assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", proof.JKT)
}

// RFC 7638 section 3.1 and RFC 8037 appendix A.3 give the thumbprint of a key, computed by their authors.
func TestDPoP_ThumbprintsMatchTheVectorsOfTheRFCs(t *testing.T) {
	rsaN := "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"

	tests := []struct {
		name string
		jwk  map[string]any
		want string
	}{
		{"RSA (RFC 7638)", map[string]any{"kty": "RSA", "n": rsaN, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"},
		{"Ed25519 (RFC 8037)", map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"},
		{"P-256 (RFC 9449)", map[string]any{"kty": "EC", "crv": "P-256", "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs", "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"}, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := publicKeyFromJWK(tc.jwk)
			require.NoError(t, err)

			got, err := jwkThumbprint(key)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// ============================================================================
// Proofs that verify
// ============================================================================

// Every algorithm a client may sign with works, and the thumbprint is that of the key that signed.
func TestDPoP_AProofOfEachAlgorithmVerifies(t *testing.T) {
	signer := newTestSigner(t)
	for _, alg := range []string{"ES256", "EdDSA", "RS256"} {
		t.Run(alg, func(t *testing.T) {
			key := newProofKey(t, alg)
			claims := goodClaims()
			claims["ath"] = "hash-of-a-token"

			proof, err := signer.VerifyDPoPProof(key.signProof(t, "dpop+jwt", key.jwk, claims))

			require.NoError(t, err)
			public, err := publicKeyFromJWK(key.jwk)
			require.NoError(t, err)
			want, err := jwkThumbprint(public)
			require.NoError(t, err)
			assert.Equal(t, want, proof.JKT)
			assert.Equal(t, "proof-1", proof.TokenID)
			assert.Equal(t, "POST", proof.Method)
			assert.Equal(t, "https://idp.example.com/oauth/token", proof.URL)
			assert.Equal(t, "hash-of-a-token", proof.AccessTokenHash)
			assert.WithinDuration(t, time.Now(), proof.IssuedAt, 5*time.Second)
		})
	}
}

func TestDPoP_ADifferentKeyHasADifferentThumbprint(t *testing.T) {
	signer := newTestSigner(t)
	a, b := newProofKey(t, "ES256"), newProofKey(t, "ES256")

	first, err := signer.VerifyDPoPProof(a.signProof(t, "dpop+jwt", a.jwk, goodClaims()))
	require.NoError(t, err)
	second, err := signer.VerifyDPoPProof(b.signProof(t, "dpop+jwt", b.jwk, goodClaims()))
	require.NoError(t, err)

	assert.NotEqual(t, first.JKT, second.JKT)
}

// A coordinate with leading zeros is written with all of its 32 bytes in a JWK, and so is in the thumbprint; a client
// that left them out is not given another identity by it.
func TestDPoP_ThumbprintIsOfTheKeyNotOfItsSpelling(t *testing.T) {
	var jwk map[string]any
	var x []byte
	for x == nil || x[0] != 0 {
		jwk = newProofKey(t, "ES256").jwk
		x, _ = base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	}
	short := map[string]any{"kty": "EC", "crv": "P-256", "x": b64(x[1:]), "y": jwk["y"]}

	full, err := publicKeyFromJWK(jwk)
	require.NoError(t, err)
	trimmed, err := publicKeyFromJWK(short)
	require.NoError(t, err)
	a, err := jwkThumbprint(full)
	require.NoError(t, err)
	b, err := jwkThumbprint(trimmed)
	require.NoError(t, err)

	assert.Equal(t, a, b)
}

// ============================================================================
// Helpers: the keys and proofs of a client
// ============================================================================

// proofKey is a key a client signs proofs with: the signing method, the key and its public JWK.
type proofKey struct {
	method  jwt.SigningMethod
	private any
	jwk     map[string]any
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newProofKey(t *testing.T, alg string) proofKey {
	t.Helper()
	switch alg {
	case "ES256":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return proofKey{jwt.SigningMethodES256, k, map[string]any{
			"kty": "EC", "crv": "P-256", "x": b64(k.X.FillBytes(make([]byte, 32))), "y": b64(k.Y.FillBytes(make([]byte, 32))),
		}}
	case "EdDSA":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return proofKey{jwt.SigningMethodEdDSA, priv, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(pub)}}
	case "RS1024":
		return newRSAProofKey(t, 1024)
	default:
		return newRSAProofKey(t, 2048)
	}
}

func newRSAProofKey(t *testing.T, bits int) proofKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return proofKey{jwt.SigningMethodRS256, k, map[string]any{
		"kty": "RSA", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
	}}
}

func goodClaims() jwt.MapClaims {
	return jwt.MapClaims{"jti": "proof-1", "htm": "POST", "htu": "https://idp.example.com/oauth/token", "iat": time.Now().Unix()}
}

// signProof makes a proof with the typ, the claims and the jwk header given.
func (k proofKey) signProof(t *testing.T, typ string, jwk any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(k.method, claims)
	tok.Header["typ"] = typ
	if jwk != nil {
		tok.Header["jwk"] = jwk
	}
	signed, err := tok.SignedString(k.private)
	require.NoError(t, err)
	return signed
}

func withMember(jwk map[string]any, name string) map[string]any {
	c := map[string]any{}
	for k, v := range jwk {
		c[k] = v
	}
	c[name] = "AQAB"
	return c
}

func withoutClaim(name string) jwt.MapClaims {
	c := goodClaims()
	delete(c, name)
	return c
}

// ============================================================================
// Proofs that are refused
// ============================================================================

// A proof that is not exactly what RFC 9449 section 4.3 describes is refused, whatever the reason.
func TestDPoP_RefusedProofs(t *testing.T) {
	signer := newTestSigner(t)
	es := newProofKey(t, "ES256")
	other := newProofKey(t, "ES256")
	ed := newProofKey(t, "EdDSA")
	weak := newProofKey(t, "RS1024")

	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, goodClaims())
	hs.Header["typ"] = "dpop+jwt"
	hs.Header["jwk"] = es.jwk
	hmacProof, err := hs.SignedString([]byte("a-shared-secret-of-sufficient-length"))
	require.NoError(t, err)

	none := jwt.NewWithClaims(jwt.SigningMethodNone, goodClaims())
	none.Header["typ"] = "dpop+jwt"
	none.Header["jwk"] = es.jwk
	noneProof, err := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	signed := es.signProof(t, "dpop+jwt", es.jwk, goodClaims())
	parts := strings.Split(signed, ".")
	parts[1] = b64([]byte(`{"jti":"x","htm":"GET","htu":"https://evil.example/","iat":1}`))
	altered := strings.Join(parts, ".")

	tests := []struct {
		name  string
		proof string
	}{
		{"empty", ""},
		{"not a jwt", "not-a-jwt"},
		{"typ is jwt", es.signProof(t, "JWT", es.jwk, goodClaims())},
		{"typ is at+jwt", es.signProof(t, "at+jwt", es.jwk, goodClaims())},
		{"no typ", es.signProof(t, "", es.jwk, goodClaims())},
		{"no jwk", es.signProof(t, "dpop+jwt", nil, goodClaims())},
		{"jwk is not an object", es.signProof(t, "dpop+jwt", "a-string", goodClaims())},
		{"jwk of another key than the signer", es.signProof(t, "dpop+jwt", other.jwk, goodClaims())},
		{"jwk with a private d", es.signProof(t, "dpop+jwt", withMember(es.jwk, "d"), goodClaims())},
		{"jwk with a symmetric k", es.signProof(t, "dpop+jwt", withMember(es.jwk, "k"), goodClaims())},
		{"EC key but EdDSA header", ed.signProof(t, "dpop+jwt", es.jwk, goodClaims())},
		{"OKP key but ES256 header", es.signProof(t, "dpop+jwt", ed.jwk, goodClaims())},
		{"unsupported curve", es.signProof(t, "dpop+jwt", map[string]any{"kty": "EC", "crv": "P-384", "x": es.jwk["x"], "y": es.jwk["y"]}, goodClaims())},
		{"point not on the curve", es.signProof(t, "dpop+jwt", map[string]any{"kty": "EC", "crv": "P-256", "x": es.jwk["x"], "y": es.jwk["x"]}, goodClaims())},
		{"unsupported key type", es.signProof(t, "dpop+jwt", map[string]any{"kty": "oct", "k": "AAAA"}, goodClaims())},
		{"weak RSA key", weak.signProof(t, "dpop+jwt", weak.jwk, goodClaims())},
		{"hmac", hmacProof},
		{"none", noneProof},
		{"payload altered after signing", altered},
		{"no iat", es.signProof(t, "dpop+jwt", es.jwk, withoutClaim("iat"))},
		{"no jti", es.signProof(t, "dpop+jwt", es.jwk, withoutClaim("jti"))},
		{"no htm", es.signProof(t, "dpop+jwt", es.jwk, withoutClaim("htm"))},
		{"no htu", es.signProof(t, "dpop+jwt", es.jwk, withoutClaim("htu"))},
		{"too large", strings.Repeat("a", 9000)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proof, err := signer.VerifyDPoPProof(tc.proof)

			assert.Error(t, err)
			assert.Nil(t, proof)
		})
	}
}
