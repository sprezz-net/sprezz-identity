package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

const (
	// dpopProofWindow is how far the iat of a proof may be from our clock, in either direction (RFC 9449 section 11.1).
	// A proof is remembered as long as it could still be accepted, so a replay is caught for exactly that time.
	dpopProofWindow = 2 * time.Minute
	// dpopTokenMethod is the method of every request to the token endpoint.
	dpopTokenMethod = "POST"
	// maxDPoPTokenIDLength is what the replay record can hold.
	maxDPoPTokenIDLength = 255
)

// invalidDPoPProof is a refusal of a proof, which the token endpoint answers as invalid_dpop_proof.
func invalidDPoPProof(format string, args ...any) error {
	return fmt.Errorf("%w: %s", port.ErrInvalidDPoPProof, fmt.Sprintf(format, args...))
}

// verifyDPoPProof applies the checks of RFC 9449 section 4.3 to a proof made for a request with this method and URL:
// the signature and the key (the crypto port), the method, the URL without query and fragment, the age, and that the
// proof was not used before. When accessToken is set (a proof that accompanies a token at a protected resource) the ath
// claim must be the hash of that token.
func (s *OAuthService) verifyDPoPProof(ctx context.Context, header, method, requestURL, accessToken string) (*model.DPoPProof, error) {
	proof, err := s.crypto.VerifyDPoPProof(header)
	if err != nil {
		return nil, invalidDPoPProof("the proof does not verify")
	}
	if err := s.checkDPoPClaims(proof, method, requestURL, accessToken); err != nil {
		return nil, err
	}

	// Last, because it records the proof: a proof that fails any check above is not spent.
	fresh, err := s.storage.ConsumeDPoPProof(ctx, proof.TokenID, proof.IssuedAt.Add(dpopProofWindow))
	if err != nil {
		return nil, fmt.Errorf("oauth_service: failed to record the dpop proof: %w", err)
	}
	if !fresh {
		return nil, invalidDPoPProof("the proof was used before")
	}
	return proof, nil
}

func (s *OAuthService) checkDPoPClaims(proof *model.DPoPProof, method, requestURL, accessToken string) error {
	if proof.Method != method {
		return invalidDPoPProof("htm does not match the method of the request")
	}
	if !sameDPoPURL(proof.URL, requestURL) {
		return invalidDPoPProof("htu does not match the URL of the request")
	}
	if len(proof.TokenID) > maxDPoPTokenIDLength {
		return invalidDPoPProof("jti is too long")
	}
	if age := s.clock.Now().Sub(proof.IssuedAt); age > dpopProofWindow || age < -dpopProofWindow {
		return invalidDPoPProof("iat is not within %s of the time of this server", dpopProofWindow)
	}
	if accessToken != "" && proof.AccessTokenHash != accessTokenHash(accessToken) {
		return invalidDPoPProof("ath is not the hash of the access token")
	}
	return nil
}

// accessTokenHash is the ath of a token: the base64url SHA-256 of its ASCII value (RFC 9449 section 4.2).
func accessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// sameDPoPURL compares the htu of a proof with the URL of the request, ignoring query and fragment, and normalising the
// scheme, the host and the default port as RFC 9449 section 4.3 advises.
func sameDPoPURL(claimed, expected string) bool {
	a, okA := normalizeDPoPURL(claimed)
	b, okB := normalizeDPoPURL(expected)
	return okA && okB && a == b
}

func normalizeDPoPURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != model.SchemeHttps && scheme != model.SchemeHttp {
		return "", false
	}
	host := strings.ToLower(u.Host)
	if scheme == model.SchemeHttps {
		host = strings.TrimSuffix(host, ":443")
	} else {
		host = strings.TrimSuffix(host, ":80")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, true
}
