package crypto

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// Digests the protocols define: PKCE (RFC 7636) and the ath of DPoP (RFC 9449)
// =============================================================================

// RFC 7636 appendix B gives a verifier and the challenge its authors computed from it. A mistake that this code and its
// tests would share cannot hide behind a vector that this code did not make.
const (
	rfc7636Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfc7636Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// RFC 9449 section 7 (figure 11 and its proof) gives an access token and the ath of the proof made for it.
const (
	rfc9449AccessToken = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
	rfc9449ATH         = "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
)

func TestDigest_TheVectorOfRFC7636(t *testing.T) {
	signer := newTestSigner(t)

	assert.Equal(t, rfc7636Challenge, signer.PKCEChallenge(rfc7636Verifier))
	assert.True(t, signer.VerifyPKCEVerifier(rfc7636Challenge, rfc7636Verifier))
}

func TestDigest_TheVectorOfRFC9449(t *testing.T) {
	assert.Equal(t, rfc9449ATH, newTestSigner(t).HashAccessToken(rfc9449AccessToken))
}

func TestDigest_APKCEVerifierThatIsNotTheRightOneDoesNotVerify(t *testing.T) {
	signer := newTestSigner(t)
	tests := map[string]string{
		"another verifier":                   strings.Repeat("b", 43),
		"the challenge used as the verifier": rfc7636Challenge, // the mistake plain would have made
		"the verifier with a letter changed": "e" + rfc7636Verifier[1:],
		"an empty verifier":                  "",
		"the verifier with a suffix":         rfc7636Verifier + "a",
	}
	for name, verifier := range tests {
		t.Run(name, func(t *testing.T) {
			assert.False(t, signer.VerifyPKCEVerifier(rfc7636Challenge, verifier))
		})
	}
}

// A challenge of another length, or none at all, never verifies, whatever the verifier: the comparison cannot be made to
// pass by an empty stored challenge (a code issued without PKCE).
func TestDigest_ADifferentStoredChallengeNeverVerifies(t *testing.T) {
	signer := newTestSigner(t)

	assert.False(t, signer.VerifyPKCEVerifier("", rfc7636Verifier))
	assert.False(t, signer.VerifyPKCEVerifier("", ""))
	assert.False(t, signer.VerifyPKCEVerifier(rfc7636Challenge[:42], rfc7636Verifier))
	assert.False(t, signer.VerifyPKCEVerifier(rfc7636Challenge+"A", rfc7636Verifier))
}

// Both digests are the same function of their input, so a token and a verifier of the same text hash alike, and each is
// 43 characters of base64url without padding.
func TestDigest_IsBase64URLWithoutPaddingOf32Bytes(t *testing.T) {
	signer := newTestSigner(t)

	for _, input := range []string{"", "a", rfc7636Verifier, strings.Repeat("z", 1000)} {
		got := signer.PKCEChallenge(input)

		assert.Len(t, got, 43)
		assert.NotContains(t, got, "=")
		assert.NotContains(t, got, "+")
		assert.NotContains(t, got, "/")
		assert.Equal(t, got, signer.HashAccessToken(input))
	}
}

// =============================================================================
// The hash stored for a browser session secret
// =============================================================================

// The hash of a session secret is what the database holds, and a session that is live holds the hash that was computed
// when it was issued. If this function ever changed, every signed-in user would be signed out at the deploy, so its value
// is pinned. The expected values were computed by an independent tool (shasum -a 256), not by this code.
func TestDigest_TheSessionSecretHashIsThePlainSHA256AndMustNotChange(t *testing.T) {
	signer := newTestSigner(t)
	tests := map[string]string{
		"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk": "13d31e961a1ad8ec2f16b10c4c982e0876a878ad6df144566ee1894acb70f9c3",
		"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}
	for secret, wantHex := range tests {
		got := signer.HashSessionSecret(secret)

		assert.Len(t, got, 32)
		assert.Equal(t, wantHex, hex.EncodeToString(got), "secret %q", secret)
	}
}

// It is the raw digest, not base64 text: the column holds bytes, and the lookup compares bytes.
func TestDigest_TheSessionSecretHashIsRawBytesAndDiffersPerSecret(t *testing.T) {
	signer := newTestSigner(t)

	a, b := signer.HashSessionSecret("secret-a"), signer.HashSessionSecret("secret-b")

	assert.Len(t, a, 32)
	assert.NotEqual(t, a, b)
	assert.Equal(t, a, signer.HashSessionSecret("secret-a"), "the same secret always has the same hash")
}
