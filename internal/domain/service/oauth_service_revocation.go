package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sprezz-identity/internal/domain/port"
)

// What a revocation did, as the code of a RevokeTokenEvent or a RevokeTokenFailedEvent.
const (
	revokedAccessToken   = "access_token"
	revokedRefreshFamily = "refresh_token_family"
	revokeNotKnown       = "token_not_known"
	revokeAnotherClient  = "token_of_another_client"
	revokeAnotherTenant  = "token_of_another_tenant"
	revokeAlreadyDone    = "already_revoked"

	// revokeAccessBlacklist is how long the jti of an access token stays on the blacklist: longer than any access token lives.
	revokeAccessBlacklist = 24 * time.Hour
)

// revocation is the outcome of one request to revoke a token. Nothing in it is a credential: what was revoked is named by
// its jti, or by the family of the refresh token, which identify it without being it.
type revocation struct {
	// kind says what was revoked, when something was.
	kind string
	// reason says why nothing was, when that is so.
	reason string
	// jti and family identify what was revoked.
	jti, family string
	// err is a fault of the server (the blacklist could not be written): not an outcome of the request.
	err error
}

// refusedAsForeign says whether a revocation was refused because the token is another client's or another tenant's.
func (r revocation) refusedAsForeign() bool {
	return r.reason == revokeAnotherClient || r.reason == revokeAnotherTenant
}

// ProcessTokenRevocation is the revocation endpoint of RFC 7009. It answers as the RFC asks: a token that is not known, or
// that is not valid any more, is a success, because there is nothing left to revoke, and it says nothing about which of those
// it was. A token that belongs to another client is the one refusal, so that a client cannot end the tokens of another.
//
// What it does with what it is given:
//   - A token that is a JWT is verified (signature, expiry) before anything is read from it. Its tenant and its client then
//     have to be those of the request, and its jti goes on the blacklist until the token would have expired anyway.
//   - A token that is not a JWT is a refresh token, which is an opaque value that names a row: that row has to be of the
//     client and the tenant of the request, and its whole family is deleted (the tokens that came from it are of one lineage).
//     The browser session is not ended: an application that gives up its tokens is not signing the user out of the IdP.
//
// A revocation is published as a RevokeTokenEvent when it revoked something and as a RevokeTokenFailedEvent when it did not.
func (s *OAuthService) ProcessTokenRevocation(ctx context.Context, cmd port.RevokeTokenCommand) error {
	if cmd.TokenString == "" {
		return fmt.Errorf("%w: missing mandatory token parameter", port.ErrInvalidRequest)
	}
	outcome := s.revoke(ctx, cmd)
	if outcome.err != nil {
		return outcome.err
	}
	s.auditRevocation(ctx, cmd, outcome)
	if outcome.refusedAsForeign() {
		return fmt.Errorf("%w: client ownership validation mismatch", port.ErrInvalidClient)
	}
	return nil
}

// revoke does the work and says what it did, without publishing anything. A JWT has two dots; everything else that a client
// can present is an opaque refresh token.
func (s *OAuthService) revoke(ctx context.Context, cmd port.RevokeTokenCommand) revocation {
	if strings.Count(cmd.TokenString, ".") == 2 {
		return s.revokeAccessToken(ctx, cmd)
	}
	return s.revokeRefreshToken(ctx, cmd)
}
