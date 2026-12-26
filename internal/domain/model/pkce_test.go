package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// RFC 7636 appendix B gives a verifier and the challenge computed from it by its authors. The digest is the crypto
// adapter's to compute, and the vector is checked there; here they only show that the values of the RFC are well formed.
const (
	rfc7636Verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfc7636Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func TestPKCE_TheValuesOfRFC7636AreWellFormed(t *testing.T) {
	assert.Equal(t, PKCEValid, CheckPKCEChallenge(rfc7636Challenge, CodeChallengeMethodS256, true))
	assert.Equal(t, PKCEValid, CheckCodeVerifierFormat(rfc7636Verifier))
}

// =============================================================================
// Which profiles must use PKCE
// =============================================================================

func TestPKCE_TheProfileDecidesAndAPublicClientWithoutItIsReported(t *testing.T) {
	tests := []struct {
		name       string
		method     TokenEndpointAuthMethod
		require    bool
		wantNeeded bool
		wantUnsafe bool
	}{
		{"public, required", AuthMethodNone, true, true, false},
		{"public, not required (registered before the rule)", AuthMethodNone, false, false, true},
		{"confidential, required", AuthMethodClientSecretBasic, true, true, false},
		{"confidential, not required", AuthMethodClientSecretPost, false, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := ApplicationProfile{TokenEndpointAuthMethod: tc.method, RequirePKCE: tc.require}

			assert.Equal(t, tc.wantNeeded, p.PKCERequired())
			assert.Equal(t, tc.wantUnsafe, p.PKCEUnprotected())
		})
	}
}

// =============================================================================
// The authorization request: method, challenge, and whether one is needed
// =============================================================================

func TestPKCE_AnAuthorizationRequestIsJudgedByMethodChallengeAndNeed(t *testing.T) {
	tests := []struct {
		name      string
		challenge string
		method    string
		required  bool
		want      PKCEErrorKind
	}{
		{"S256 with a good challenge", rfc7636Challenge, "S256", true, PKCEValid},
		{"S256 with a good challenge, not required", rfc7636Challenge, "S256", false, PKCEValid},
		{"no PKCE where none is required", "", "", false, PKCEValid},
		{"no challenge where one is required", "", "", true, PKCEChallengeRequired},
		{"a method without a challenge", "", "S256", false, PKCEMethodWithoutChallenge},
		{"a method without a challenge, required", "", "S256", true, PKCEMethodWithoutChallenge},
		{"plain", rfc7636Verifier, "plain", true, PKCEMethodUnsupported},
		{"plain, though not required", rfc7636Verifier, "plain", false, PKCEMethodUnsupported},
		{"an unknown method", rfc7636Challenge, "S512", false, PKCEMethodUnsupported},
		{"the method in lower case", rfc7636Challenge, "s256", false, PKCEMethodUnsupported},
		{"no method (RFC 7636 would read plain)", rfc7636Challenge, "", false, PKCEMethodUnsupported},
		{"a challenge that is too short", "abc", "S256", false, PKCEChallengeMalformed},
		{"a challenge that is too long", rfc7636Challenge + "A", "S256", false, PKCEChallengeMalformed},
		{"a challenge that is not base64url", strings.Repeat("!", 43), "S256", false, PKCEChallengeMalformed},
		{"a padded challenge", rfc7636Challenge[:42] + "=", "S256", false, PKCEChallengeMalformed},
		{"a standard base64 challenge", strings.Repeat("+", 43), "S256", false, PKCEChallengeMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, CheckPKCEChallenge(tc.challenge, tc.method, tc.required))
		})
	}
}

// =============================================================================
// The token request: the shape of the verifier
// =============================================================================

func TestPKCE_TheVerifierIsCheckedForFormat(t *testing.T) {
	tests := []struct {
		name     string
		verifier string
		want     PKCEErrorKind
	}{
		{"the verifier of the RFC", rfc7636Verifier, PKCEValid},
		{"the longest allowed", strings.Repeat("a", 128), PKCEValid},
		{"the shortest allowed", strings.Repeat("a", 43), PKCEValid},
		{"the allowed punctuation", "-._~" + strings.Repeat("a", 40), PKCEValid},
		{"none", "", PKCEVerifierMissing},
		{"one too short", strings.Repeat("a", 42), PKCEVerifierMalformed},
		{"one too long", strings.Repeat("a", 129), PKCEVerifierMalformed},
		{"a character outside the set", rfc7636Verifier[:42] + "+", PKCEVerifierMalformed},
		{"a space", strings.Repeat("a", 42) + " ", PKCEVerifierMalformed},
		{"padding", strings.Repeat("a", 42) + "=", PKCEVerifierMalformed},
		{"a non-ASCII letter", strings.Repeat("a", 42) + "é", PKCEVerifierMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, CheckCodeVerifierFormat(tc.verifier))
		})
	}
}
