package service

import (
	"context"
	"errors"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

func (s *OAuthService) revokeAccessToken(ctx context.Context, cmd port.RevokeTokenCommand) revocation {
	claims, err := s.crypto.VerifyToken(cmd.TokenString)
	if err != nil {
		// Not one of ours, forged, or expired: there is nothing to revoke, and saying which would be an oracle.
		return revocation{reason: revokeNotKnown}
	}
	if tid, _ := claims["tid"].(string); tid != cmd.TenantID.String() {
		return revocation{reason: revokeAnotherTenant}
	}
	client, _ := claims["client_id"].(string)
	if client == "" {
		client, _ = claims["azp"].(string)
	}
	if client != cmd.ClientID {
		return revocation{reason: revokeAnotherClient}
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return revocation{reason: revokeNotKnown}
	}
	// A failure to read the list is not "not revoked": the revocation goes on to write the token, which is idempotent, and a fault
	// of the storage shows there. Here it is returned at once, so the client is told to retry and not that its token is ended.
	revoked, err := s.storage.IsTokenRevoked(ctx, jti)
	if err != nil {
		return revocation{err: fmt.Errorf("oauth_service: could not read the revocation list: %w", err)}
	}
	if revoked {
		return revocation{reason: revokeAlreadyDone, jti: jti}
	}
	if err := s.storage.RevokeToken(ctx, jti, s.clock.Now().Add(revokeAccessBlacklist)); err != nil {
		return revocation{err: fmt.Errorf("oauth_service: failed to blacklist the token: %w", err)}
	}
	return revocation{kind: revokedAccessToken, jti: jti}
}

func (s *OAuthService) revokeRefreshToken(ctx context.Context, cmd port.RevokeTokenCommand) revocation {
	record, err := s.storage.GetRefreshToken(ctx, cmd.TokenString)
	if err != nil {
		if errors.Is(err, port.ErrSessionNotFound) {
			return revocation{reason: revokeNotKnown}
		}
		return revocation{err: fmt.Errorf("oauth_service: failed to look the refresh token up: %w", err)}
	}
	if record.TenantID != cmd.TenantID {
		return revocation{reason: revokeAnotherTenant}
	}
	if record.ClientID != cmd.ClientID {
		return revocation{reason: revokeAnotherClient}
	}
	if err := s.storage.RevokeRefreshTokenFamily(ctx, record.TokenFamilyID); err != nil {
		return revocation{err: fmt.Errorf("oauth_service: failed to revoke the token family: %w", err)}
	}
	return revocation{kind: revokedRefreshFamily, family: record.TokenFamilyID}
}

// auditRevocation publishes what a revocation did. The tenant is the request's, and the actor is the client that asked. What
// is recorded is the kind of token and the id that names it (the jti, or the family), never the token.
func (s *OAuthService) auditRevocation(ctx context.Context, cmd port.RevokeTokenCommand, r revocation) {
	details := map[string]string{}
	if r.jti != "" {
		details["jti"] = r.jti
	}
	if r.family != "" {
		details["token_family"] = r.family
	}
	event := port.AuditEvent{TenantID: cmd.TenantID, Actor: clientActor(cmd.ClientID), ClientID: cmd.ClientID, Details: details}
	switch {
	case r.kind != "":
		event.Type, event.Outcome, event.Severity = model.RevokeTokenEvent, model.AuditOutcomeSuccess, model.AuditSeverityInfo
		details["token_type"] = r.kind
	case r.refusedAsForeign():
		// Asking to end the tokens of someone else is not a client mistake.
		event.Type, event.Outcome, event.Severity, event.Reason = model.RevokeTokenFailedEvent, model.AuditOutcomeDenied, model.AuditSeverityWarning, r.reason
	default:
		event.Type, event.Outcome, event.Severity, event.Reason = model.RevokeTokenFailedEvent, model.AuditOutcomeFailure, model.AuditSeverityInfo, r.reason
	}
	port.PublishAudit(ctx, s.event, event)
}
