package service

import (
	"context"
	"strconv"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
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

// Reasons and ways of a session ending. They are codes, and none of them holds anything a request sent.
const (
	// auditReasonSessionNotEnded is a sign-off that did not end the session: the person believes they are signed out, and the
	// session is still there. It is a fault of the storage, so it is a failure and not a refusal.
	auditReasonSessionNotEnded = "session_not_ended"
	// auditReasonTokenReuse is a session ended because a refresh token of its family was used twice.
	auditReasonTokenReuse = "token_reuse"

	// How a sign-off reached the server: the end-session endpoint (RP-initiated logout), the sign-out of the console, or the
	// identity provider telling the console that its own session ended (front-channel logout).
	signOffViaEndSession   = "end_session"
	signOffViaConsole      = "console"
	signOffViaFrontChannel = "front_channel"
)

// signOff is a session that a person ended, or tried to.
type signOff struct {
	tenant    *model.Tenant // may be nil: the event then names the tenant by its id only
	tenantID  uuid.UUID
	subject   string // the user profile id
	sessionID string
	clientID  string // the client the request was made for, when it is known from a verified hint
	via       string
	ended     bool
	details   map[string]string
}

// event is the SignOffEvent. A sign-off that could not end the session is a failure with a warning: the session is still
// alive, and the person was not told. The cookie of the session is not recorded; its ID is, because it ties the sign-off to
// the sign-on and the tokens of the same session.
func (o signOff) event() port.AuditEvent {
	outcome, severity, reason := model.AuditOutcomeSuccess, model.AuditSeverityInfo, ""
	if !o.ended {
		outcome, severity, reason = model.AuditOutcomeFailure, model.AuditSeverityWarning, auditReasonSessionNotEnded
	}
	details := map[string]string{"session_id": o.sessionID, "via": o.via}
	for k, v := range o.details {
		details[k] = v
	}
	event := port.AuditEvent{
		TenantID: o.tenantID,
		Type:     model.SignOffEvent,
		Outcome:  outcome,
		Severity: severity,
		Actor:    port.AuditActor{Kind: model.AuditActorUser, ID: o.subject},
		ClientID: o.clientID,
		Reason:   reason,
		Details:  details,
	}
	return auditTenant(o.tenant, event)
}

// sessionRevokedEvent is a session that was ended by the server and not by the person it belongs to. The reason says why.
func sessionRevokedEvent(tenant *model.Tenant, tenantID uuid.UUID, subject, sessionID, reason string) port.AuditEvent {
	event := port.AuditEvent{
		TenantID: tenantID,
		Type:     model.SessionRevokedEvent,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorSystem},
		Target:   port.AuditTarget{Kind: "user", ID: subject},
		Reason:   reason,
		Details:  map[string]string{"session_id": sessionID},
	}
	return auditTenant(tenant, event)
}

// confirmedDetail is the detail that says whether the person answered the question of the end-session page.
func confirmedDetail(confirmed bool) string { return strconv.FormatBool(confirmed) }
