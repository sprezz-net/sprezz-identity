package service

import (
	"context"
	"fmt"
	"log/slog"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// checkPKCERequest judges the PKCE parameters of an authorization request, or of a pushed one, before anything is stored
// for it. A refusal is an invalid_request (RFC 7636 section 4.4.1), and it names the parameter and never echoes a value.
//
// A public client that predates the rule (its profile has RequirePKCE off) is let through and the server says so in the
// log, so an administrator knows which clients still run without it.
func (s *OAuthService) checkPKCERequest(ctx context.Context, tenant *model.Tenant, app *model.Application, profile *model.ApplicationProfile, challenge, method string) error {
	required := profile != nil && profile.PKCERequired()
	if err := pkceRequestError(model.CheckPKCEChallenge(challenge, method, required)); err != nil {
		s.auditPKCE(ctx, tenant, app, model.PKCEValidationFailedEvent, model.AuditOutcomeDenied, err.Error())
		return fmt.Errorf("%w: %w", port.ErrInvalidRequest, err)
	}
	if warnUnprotected(tenant, app, profile, challenge) {
		s.auditPKCE(ctx, tenant, app, model.PublicClientWithoutPKCEEvent, model.AuditOutcomeSuccess, "pkce_not_required")
	}
	return nil
}

// auditPKCE records a refusal of an authorization request for its PKCE parameters, or the passing of a public client that
// uses none. The reason is a fixed message of the model (it names the parameter and never a value).
func (s *OAuthService) auditPKCE(ctx context.Context, tenant *model.Tenant, app *model.Application, kind model.AuditEventType, outcome model.AuditOutcome, reason string) {
	event := auditTenant(tenant, port.AuditEvent{
		Type:     kind,
		Outcome:  outcome,
		Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorClient},
		Reason:   reason,
	})
	if app != nil {
		event.ClientID = app.ClientID
		event.Actor.ID = app.ClientID
	}
	port.PublishAudit(ctx, s.event, event)
}

// checkPKCEVerifier is the check at the token endpoint, the one that actually protects a code. The stored challenge is
// what the authorization request was bound to; with one, the verifier must match it. Without one the code was issued
// without PKCE, which is a refusal when the client has to use it: a public client always, a confidential one when its
// profile says so. That also covers a code that was issued before the setting was switched on.
func (s *OAuthService) checkPKCEVerifier(_ context.Context, cmd port.ExchangeCodeForTokensCommand, session *model.AuthorizationCodeSession) error {
	if session.CodeChallenge == "" {
		if cmd.ApplicationProfile != nil && cmd.ApplicationProfile.PKCERequired() {
			return fmt.Errorf("%w: this client must use PKCE and the code was not bound to a code_challenge", port.ErrInvalidGrant)
		}
		return nil
	}
	// RFC 7636 section 4.6: a verifier that is missing, malformed or wrong is invalid_grant.
	if err := pkceRequestError(model.CheckCodeVerifierFormat(cmd.CodeVerifier)); err != nil {
		return fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}
	if !s.crypto.VerifyPKCEVerifier(session.CodeChallenge, cmd.CodeVerifier) {
		return fmt.Errorf("%w: %w", port.ErrInvalidGrant, port.ErrPKCEVerifierMismatch)
	}
	return nil
}

// pkceRequestError maps what the model found wrong to the error the domain reports. It is nil when nothing is wrong.
func pkceRequestError(kind model.PKCEErrorKind) error {
	switch kind {
	case model.PKCEChallengeRequired:
		return port.ErrPKCEChallengeRequired
	case model.PKCEMethodWithoutChallenge:
		return port.ErrPKCEMethodWithout
	case model.PKCEMethodUnsupported:
		return port.ErrPKCEMethodUnsupported
	case model.PKCEChallengeMalformed:
		return port.ErrPKCEChallengeInvalid
	case model.PKCEVerifierMissing:
		return port.ErrPKCEVerifierMissing
	case model.PKCEVerifierMalformed:
		return port.ErrPKCEVerifierInvalid
	}
	return nil
}

// warnUnprotected logs a public client that is allowed to run without PKCE, once per authorization request that does not
// use it. The administrator can switch the profile's setting on to close it.
//
// It reports whether the request was one of those.
func warnUnprotected(tenant *model.Tenant, app *model.Application, profile *model.ApplicationProfile, challenge string) bool {
	if profile == nil || !profile.PKCEUnprotected() || challenge != "" {
		return false
	}
	attrs := []any{"profile", profile.ProfileName}
	if tenant != nil {
		attrs = append(attrs, "tenant_id", tenant.ID)
	}
	if app != nil {
		attrs = append(attrs, "client_id", app.ClientID)
	}
	slog.Warn("a public client is using the authorization code flow without PKCE: its codes can be redeemed by whoever intercepts them; switch on require_pkce in its profile", attrs...)
	return true
}
