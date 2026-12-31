package service

import (
	"context"
	"errors"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// Reasons recorded with the security events. They are codes, so that alerts can match on them; none of them holds
// anything the caller sent.
const (
	auditReasonUnknownAccount = "unknown_account"
	auditReasonBadPassword    = "bad_password"
	auditReasonLocked         = "account_locked"
	auditReasonBlocked        = "account_blocked"
	auditReasonNotActivated   = "account_not_activated"
)

// auditTenant is the tenant of an event: its id and its domain, which stays meaningful after the tenant is deleted.
func auditTenant(tenant *model.Tenant, event port.AuditEvent) port.AuditEvent {
	if tenant != nil {
		event.TenantID = tenant.ID
		event.TenantDomain = tenant.Domain
	}
	return event
}

// auditDPoPRefusal records a refused DPoP proof, and returns err so that it can be used as `return s.auditDPoPRefusal(..)`.
// Only refusals are recorded: a failure of the server (storage) is not an attack. The messages of these errors are fixed
// text of this server, made without anything the client sent, so the message is kept as the detail.
func (s *OAuthService) auditDPoPRefusal(ctx context.Context, tenantID uuid.UUID, tenantDomain string, err error) error {
	if err == nil || (!errors.Is(err, port.ErrInvalidDPoPProof) && !errors.Is(err, port.ErrInvalidGrant)) {
		return err
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID:     tenantID,
		TenantDomain: tenantDomain,
		Type:         model.DPoPProofRejectedEvent,
		Outcome:      model.AuditOutcomeDenied,
		Severity:     model.AuditSeverityWarning,
		Actor:        port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:       "invalid_dpop_proof",
		Details:      map[string]string{"message": err.Error()},
	})
	return err
}
