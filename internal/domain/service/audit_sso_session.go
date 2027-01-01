package service

import (
	"context"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// auditReasonSessionNotCreated is the reason of a sign-in that the credentials allowed and that still did not end in a
// session: the user was told it failed, and without this event the trail would not say so.
const auditReasonSessionNotCreated = "session_not_created"

// WithEvent gives the service the place where sign-ons are published. Without one nothing is.
func (s *SSOSessionService) WithEvent(e port.Event) *SSOSessionService {
	s.event = e
	return s
}

// signOnEventOf is the event type of a successful sign-in. A federated sign-in has an event of its own, so that it can be
// found without reading a detail; a password sign-in and the sign-in that follows a sign-up are both a SignOnEvent.
func signOnEventOf(method model.SignOnMethod) model.AuditEventType {
	if method == model.SignOnFederated {
		return model.FederatedSignOnEvent
	}
	return model.SignOnEvent
}

// signOnMethodOf is the method of a command, with the meaning of an empty one.
func signOnMethodOf(cmd port.PromoteSessionCommand) model.SignOnMethod {
	if cmd.Method == "" {
		return model.SignOnPassword
	}
	return cmd.Method
}

// auditSignedOn publishes a sign-in at the moment its session exists. Publishing here and not where the credentials are
// checked is the point: a success event cannot be published for a sign-in that then failed to produce a session.
//
// The cookie secret is not recorded. The session ID is: it is what ties this event to the tokens and the sign-off that
// follow, and it is not a credential (the cookie carries a different, random secret).
func (s *SSOSessionService) auditSignedOn(ctx context.Context, cmd port.PromoteSessionCommand, session model.SSOSession) {
	method := signOnMethodOf(cmd)
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     signOnEventOf(method),
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityInfo,
		Actor:    port.AuditActor{Kind: model.AuditActorUser, ID: session.UserProfileID.String()},
		ACR:      session.ACR,
		Details: map[string]string{
			"provider_id": session.IdentityProviderID.String(),
			"method":      string(method),
			"session_id":  session.ID.String(),
		},
	})
}

// auditSignOnNotCompleted publishes a sign-in whose session could not be made. Whoever it was, they proved who they are and
// were told it failed, so the account is named. The cause is in the log: it can be a fault of the server, and the event
// records that the sign-in failed, not why the storage did.
func (s *SSOSessionService) auditSignOnNotCompleted(ctx context.Context, cmd port.PromoteSessionCommand) {
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.SignOnFailedEvent,
		Outcome:  model.AuditOutcomeFailure,
		Severity: model.AuditSeverityNotice,
		Actor:    port.AuditActor{Kind: model.AuditActorUser, ID: cmd.UserProfileID.String()},
		Reason:   auditReasonSessionNotCreated,
		Details: map[string]string{
			"provider_id": cmd.IdentityProviderID.String(),
			"method":      string(signOnMethodOf(cmd)),
			"session_id":  cmd.SessionID.String(),
		},
	})
}
