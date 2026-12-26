package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

// s256 is the base64url (no padding) SHA-256 of the ASCII text: the digest both RFC 7636 (the code_challenge of a
// code_verifier) and RFC 9449 (the ath of an access token) define.
func s256(text string) string {
	sum := sha256.Sum256([]byte(text))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// PKCEChallenge is the S256 code_challenge of a code_verifier (RFC 7636 section 4.2).
func (s *JWTSigner) PKCEChallenge(verifier string) string {
	return s256(verifier)
}

// VerifyPKCEVerifier reports whether the S256 of the verifier is the stored challenge. The two are compared in constant
// time, so how long the answer takes does not tell how much of the challenge was right.
func (s *JWTSigner) VerifyPKCEVerifier(challenge, verifier string) bool {
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(s256(verifier))) == 1
}

// HashAccessToken is the ath claim of a DPoP proof for an access token (RFC 9449 section 4.2).
func (s *JWTSigner) HashAccessToken(accessToken string) string {
	return s256(accessToken)
}

// HashSessionSecret is the SHA-256 of a session secret as it appears in the cookie. It is the hash that has always been
// stored for a session, so it must stay exactly this.
func (s *JWTSigner) HashSessionSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}
