package model

import "encoding/base64"

// PKCE (RFC 7636) binds an authorization code to the client that asked for it, so that a code intercepted on its way
// back through the browser is of no use to whoever took it. Only the S256 method is supported: with "plain" the
// challenge is the verifier itself, so anyone who can see the authorization request can redeem the code and nothing is
// protected. RFC 9700 and OAuth 2.1 both say to use S256.
//
// This file holds the rules about the shape of the data. The digest itself (SHA-256 and the constant-time comparison) is
// computed behind port.Crypto, like every other cryptographic operation.
const (
	// CodeChallengeMethodS256 is the only code_challenge_method this server accepts.
	CodeChallengeMethodS256 = "S256"

	// s256ChallengeLength is the length of a base64url (no padding) SHA-256 digest: 32 bytes are 43 characters.
	s256ChallengeLength = 43
	// minCodeVerifierLength and maxCodeVerifierLength are the bounds RFC 7636 section 4.1 puts on a code_verifier.
	minCodeVerifierLength = 43
	maxCodeVerifierLength = 128
)

// PKCEErrorKind says what is wrong with the PKCE parameters of a request. The domain maps it to a protocol error.
type PKCEErrorKind int

const (
	// PKCEValid means nothing is wrong.
	PKCEValid PKCEErrorKind = iota
	// PKCEChallengeRequired: the client must use PKCE and sent no code_challenge.
	PKCEChallengeRequired
	// PKCEMethodWithoutChallenge: a code_challenge_method came without a code_challenge.
	PKCEMethodWithoutChallenge
	// PKCEMethodUnsupported: the method is not S256 (an omitted method included).
	PKCEMethodUnsupported
	// PKCEChallengeMalformed: the challenge is not a base64url SHA-256 digest.
	PKCEChallengeMalformed
	// PKCEVerifierMissing: the token request has no code_verifier.
	PKCEVerifierMissing
	// PKCEVerifierMalformed: the verifier is not 43 to 128 characters of A-Z a-z 0-9 - . _ ~.
	PKCEVerifierMalformed
)

// PKCERequired reports whether a client of this profile must use PKCE. It is the RequirePKCE setting of the profile and
// nothing else, so that a public client registered before PKCE was required keeps working until an administrator
// switches the setting on. A profile cannot be created or saved with a public client and the setting off, so only
// profiles that predate the rule can be in that state.
func (p ApplicationProfile) PKCERequired() bool {
	return p.RequirePKCE
}

// PKCEUnprotected reports whether this profile is a public client that may still skip PKCE: it predates the rule. It is
// what the server warns about, and what the profile page shows a note for.
func (p ApplicationProfile) PKCEUnprotected() bool {
	return p.TokenEndpointAuthMethod == AuthMethodNone && !p.RequirePKCE
}

// CheckPKCEChallenge judges the PKCE parameters of an authorization request or a pushed authorization request. required
// says the client must use PKCE. It reports PKCEValid for a good request, and also for a request without PKCE when none
// is required.
func CheckPKCEChallenge(challenge, method string, required bool) PKCEErrorKind {
	if challenge == "" {
		switch {
		case method != "":
			return PKCEMethodWithoutChallenge
		case required:
			return PKCEChallengeRequired
		}
		return PKCEValid
	}
	// RFC 7636 section 4.3 makes "plain" the default when the method is left out, and plain protects nothing, so an
	// omitted method is refused as well: the client has to say S256.
	if method != CodeChallengeMethodS256 {
		return PKCEMethodUnsupported
	}
	if !isBase64URL(challenge, s256ChallengeLength) {
		return PKCEChallengeMalformed
	}
	return PKCEValid
}

// CheckCodeVerifierFormat judges the shape of the code_verifier of a token request (RFC 7636 section 4.1). Whether it
// matches the challenge is a question for the digest, asked after this.
func CheckCodeVerifierFormat(verifier string) PKCEErrorKind {
	if verifier == "" {
		return PKCEVerifierMissing
	}
	if len(verifier) < minCodeVerifierLength || len(verifier) > maxCodeVerifierLength || !isVerifierCharset(verifier) {
		return PKCEVerifierMalformed
	}
	return PKCEValid
}

// isVerifierCharset reports whether every character is one RFC 7636 allows in a code_verifier (the unreserved set).
func isVerifierCharset(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// isBase64URL reports whether s is unpadded base64url text of exactly length characters.
func isBase64URL(s string, length int) bool {
	if len(s) != length {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}
