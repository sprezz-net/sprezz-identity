package service

import (
	"context"
	"errors"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// Where a refused redirect was asked for. A post-logout redirect is not a different event, only a different place.
const (
	redirectKindAuthorize  = "authorize"
	redirectKindPAR        = "par"
	redirectKindPostLogout = "post_logout"
)

// redirectRefusalReason is why a redirect target was refused, as a code an alert can match on. The error of the validator
// names a rule and never a value, but it is a sentence, and a code is what is stored. It is empty for an error that is not
// a refusal of the target.
func redirectRefusalReason(err error) string {
	switch {
	case errors.Is(err, ErrInvalidRedirectURI):
		return "malformed"
	case errors.Is(err, ErrClientRedirectNotAllowed):
		return "not_registered_for_client"
	case errors.Is(err, ErrPostLogoutRedirectNotAllowed):
		return "post_logout_not_registered"
	case errors.Is(err, ErrRedirectNotAllowed):
		return "not_allowed_for_tenant"
	default:
		return ""
	}
}

// auditRedirectRefused publishes a redirect target that was refused. It does nothing for an error that is not a refusal of
// the target (a failure of the server is not an attack). The target is what the client sent: it is recorded as scheme, host
// and path only, because a redirect URI can carry a code or a state in its query, and it is cut in length.
//
// It is published for a request that asks for a target that is not registered: the attempt to have a code sent to a
// place the client never registered is what this event is for.
func (s *OAuthService) auditRedirectRefused(ctx context.Context, tenant *model.Tenant, clientID, kind, redirectURI string, err error) {
	if err == nil || s.event == nil {
		return
	}
	reason := redirectRefusalReason(err)
	if reason == "" {
		return // not a refusal of the target: a failure of the server is not an attack
	}
	actor := port.AuditActor{Kind: model.AuditActorAnonymous}
	if clientID != "" {
		actor = port.AuditActor{Kind: model.AuditActorClient, ID: clientID}
	}
	port.PublishAudit(ctx, s.event, auditTenant(tenant, port.AuditEvent{
		Type:     model.RedirectURIRejectedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityWarning,
		Actor:    actor,
		ClientID: clientID,
		Reason:   reason,
		Details:  map[string]string{"kind": kind, "redirect_uri": model.SanitizeAuditURL(redirectURI)},
	}))
}
