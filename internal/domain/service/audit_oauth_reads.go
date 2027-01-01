package service

import (
	"context"
	"errors"
	"strconv"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// The reasons of an IntrospectTokenFailedEvent and a UserInfoRequestFailedEvent. They are codes, and none holds anything a
// client sent.
const (
	reasonMissingToken = "missing_token"
	reasonPublicClient = "public_client"

	userInfoNoCredentials     = "missing_credentials"
	userInfoUnsupportedScheme = "unsupported_scheme"
	userInfoTokenInactive     = "token_inactive"
	userInfoSubjectInvalid    = "subject_invalid"
	userInfoUserNotFound      = "user_not_found"
	userInfoUserNotAllowed    = "user_not_allowed"
)

// auditIntrospectionRefused publishes an introspection request that was refused, or that asked about a token of another tenant.
// A successful introspection is not published: a resource server introspects on every request it gets, and an event for each
// would be an access log. What is published is what a resource server does not do in good faith: to call without being
// authenticated, to call without a token, or to ask this tenant about a token of another.
func (s *OAuthService) auditIntrospectionRefused(ctx context.Context, cmd port.IntrospectTokenCommand, reason string) {
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.IntrospectTokenFailedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    clientActor(cmd.ClientID),
		ClientID: cmd.ClientID,
		Reason:   reason,
	})
}

// auditIntrospectionAnswered says that an introspection was answered, with active true or false. It is the hand-off to the
// counter of the audit adapter (model.AuditEventType.HandOff): the event is not stored, a minute of them is published as one
// IntrospectTokenRollupEvent per client. It holds the client and the answer, and never the token, because the rollup keeps
// nothing else. A call that was refused has its own event and is not counted here.
func (s *OAuthService) auditIntrospectionAnswered(ctx context.Context, cmd port.IntrospectTokenCommand, active bool) {
	answer := answerActive
	if !active {
		answer = answerInactive
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.IntrospectTokenCalledEvent,
		ClientID: cmd.ClientID,
		Details:  map[string]string{"answer": answer},
	})
}

// auditUserInfoAnswered says that a userinfo request was answered. The same hand-off as for an introspection: it is counted
// per client, never stored, and never holds the token or the subject.
func (s *OAuthService) auditUserInfoAnswered(ctx context.Context, tenantID uuid.UUID, clientID string) {
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: tenantID,
		Type:     model.UserInfoRequestCalledEvent,
		ClientID: clientID,
	})
}

// What the hand-off of an introspection says about the answer.
const (
	answerActive   = "active"
	answerInactive = "inactive"
)

// userInfoRefusal is the refusal of a userinfo request, with the code that says why. It wraps the error the handler maps to
// the answer, so the answer does not change; the code is for the event only.
type userInfoRefusal struct {
	reason, detail, clientID, subject string
	err                               error
}

func (r *userInfoRefusal) Error() string { return r.err.Error() }
func (r *userInfoRefusal) Unwrap() error { return r.err }

// refuseUserInfo builds the refusal. detail says why a token is inactive, when that is what the refusal is about.
func refuseUserInfo(reason, detail, clientID, subject string, err error) error {
	return &userInfoRefusal{reason: reason, detail: detail, clientID: clientID, subject: subject, err: err}
}

// ProcessUserInfoRequest is the userinfo endpoint. A request that is refused is published as a UserInfoRequestFailedEvent; one
// that is answered is not, for the reason that an introspection is not: a client calls it on every read of a profile.
func (s *OAuthService) ProcessUserInfoRequest(ctx context.Context, cmd port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
	claims, err := s.processUserInfoRequest(ctx, cmd)
	if err != nil {
		s.auditUserInfoRefused(ctx, cmd, err)
	}
	return claims, err
}

// auditUserInfoRefused publishes the refusal, unless it is one that has an event of its own (a DPoP proof) or is not a
// refusal (a fault of the server). The actor is the client of the token when the token was good enough to say.
func (s *OAuthService) auditUserInfoRefused(ctx context.Context, cmd port.UserInfoRequestCommand, err error) {
	var refusal *userInfoRefusal
	if !errors.As(err, &refusal) || s.event == nil {
		return
	}
	event := port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.UserInfoRequestFailedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    clientActor(refusal.clientID),
		ClientID: refusal.clientID,
		Reason:   refusal.reason,
	}
	if refusal.detail != "" {
		event.Details = map[string]string{"cause": refusal.detail}
	}
	if refusal.subject != "" {
		event.Target = port.AuditTarget{Kind: "user", ID: refusal.subject}
	}
	port.PublishAudit(ctx, s.event, event)
}

// auditClientRegistered publishes a client that was registered dynamically (RFC 7591), through the public endpoint or by the
// console when it signs in. What is recorded is the client that now exists, the profile and the group it was put under, the
// mode of the tenant that allowed it and how many redirect URIs it has: enough to find it and to see how it got there. Never
// its secret (it is shown once, to the client, and is not kept in plaintext), and not the software statement that vouched for
// it, which is a signed credential.
func (s *OAuthService) auditClientRegistered(ctx context.Context, tenant *model.Tenant, app model.Application, profile *model.ApplicationProfile, group *model.ApplicationGroup, mode model.DCRMode, redirects int) {
	port.PublishAudit(ctx, s.event, auditTenant(tenant, port.AuditEvent{
		Type:     model.DynamicClientRegisteredEvent,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityNotice,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Target:   port.AuditTarget{Kind: "client", ID: app.ClientID},
		ClientID: app.ClientID,
		Details: map[string]string{
			"client_name":   app.ApplicationName,
			"profile":       profile.ProfileName,
			"group":         group.GroupName,
			"dcr_mode":      string(mode),
			"confidential":  strconv.FormatBool(app.ClientSecretHash != nil),
			"redirect_uris": strconv.Itoa(redirects),
		},
	}))
}

// registrationRefusalReason is the code of a refusal of a registration, or empty for an error that is not one: a failure of the
// storage is not an attack. The codes are the text of the sentinels, so they are the same in the event and in the answer.
func registrationRefusalReason(err error) string {
	for _, sentinel := range []error{
		port.ErrDCRDisabled, port.ErrDCRStatementRequired, port.ErrDCRStatementInvalid, port.ErrDCRClientNameRequired,
		port.ErrDCRPayloadInvalid, port.ErrDCRAnchorNotConfigured, port.ErrDCRTargetUnknown, port.ErrDCRTargetDisabled,
		port.ErrDCRPublicOnConfidential, port.ErrDCRRedirectNotAllowed,
	} {
		if errors.Is(err, sentinel) {
			return sentinel.Error()
		}
	}
	return ""
}

// auditRegistrationRefused publishes a registration that was refused. Anyone can post to a public registration endpoint, so this
// is what an attacker repeats, and it is noisy. It records the code and nothing the request said: not the name of the client
// (it is chosen by whoever asks, and is not needed to see what happened), not the redirect URIs, and not the software
// statement, which is a signed credential. The mode of the tenant is recorded because it says what was being asked of.
func (s *OAuthService) auditRegistrationRefused(ctx context.Context, tenantID uuid.UUID, err error) {
	reason := registrationRefusalReason(err)
	if reason == "" || s.event == nil {
		return
	}
	event := port.AuditEvent{
		TenantID: tenantID,
		Type:     model.DynamicClientRegistrationFailedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:   reason,
	}
	if tenant, terr := s.storage.ResolveTenantByUUID(ctx, tenantID); terr == nil && tenant != nil {
		event = auditTenant(tenant, event)
		event.Details = map[string]string{"dcr_mode": string(tenant.Config.DCRMode)}
	}
	port.PublishAudit(ctx, s.event, event)
}
