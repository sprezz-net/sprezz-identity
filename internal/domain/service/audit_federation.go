package service

import (
	"context"
	"errors"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// Reasons of a failed federated sign-in that are about the account, as the local sign-in names them, and the one about the
// tenant. The others are the text of the sentinels in port/errors.go.
const (
	auditReasonApprovalPending = "account_approval_pending"
	auditReasonDeactivated     = "account_deactivated"
	auditReasonTenantInactive  = "tenant_inactive"
)

// federatedTrace is what the callback has found out by the time it fails: the provider, and the account once there is one.
// The failure event names them, so that an investigation can tell one provider or account from another.
type federatedTrace struct {
	provider *model.IdentityProvider
	userID   uuid.UUID
}

// WithEvent gives the service the place where failed federated sign-ins are published. Without one nothing is. The success
// is published when the session exists (SSOSessionService.PromoteSession), not here.
func (s *FederationService) WithEvent(e port.Event) *FederationService {
	s.event = e
	return s
}

// federatedFailureReason is the reason code of a failure of the callback, or empty for an error that is not a refusal: a
// fault of the storage or the network is not an attack, and a reason cannot be made up for it.
func federatedFailureReason(err error) string {
	switch {
	case errors.Is(err, port.ErrTenantInactive):
		return auditReasonTenantInactive
	case errors.Is(err, model.ErrAccountBlocked):
		return auditReasonBlocked
	case errors.Is(err, model.ErrAccountNotActivated):
		return auditReasonNotActivated
	case errors.Is(err, model.ErrAccountApprovalPending):
		return auditReasonApprovalPending
	case errors.Is(err, model.ErrAccountDeactivated):
		return auditReasonDeactivated
	}
	for _, sentinel := range []error{
		port.ErrFederationStateInvalid, port.ErrFederationStateExpired, port.ErrFederationProviderUnavailable,
		port.ErrFederationTokenExchangeFailed, port.ErrFederationAssertionInvalid, port.ErrFederationEmailUnverified,
		port.ErrFederationNoMatchingAccount,
	} {
		if errors.Is(err, sentinel) {
			return sentinel.Error()
		}
	}
	return ""
}

// auditFederatedFailure publishes a callback that did not sign anyone in. A forged or replayed callback is something an
// attacker repeats, so the event is noisy. It holds the provider and, when the account was found, the account. It never holds
// the state, the code, the tokens, or any claim of the provider: the email and the subject are the provider's data about a person.
func (s *FederationService) auditFederatedFailure(ctx context.Context, cmd port.FederatedCallbackCommand, trace *federatedTrace, err error) {
	reason := federatedFailureReason(err)
	if reason == "" {
		return
	}
	actor := port.AuditActor{Kind: model.AuditActorAnonymous}
	if trace.userID != uuid.Nil {
		actor = port.AuditActor{Kind: model.AuditActorUser, ID: trace.userID.String()}
	}
	details := map[string]string{"method": string(model.SignOnFederated)}
	if trace.provider != nil {
		details["provider_id"] = trace.provider.ID.String()
		details["provider"] = trace.provider.Alias
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.FederatedSignOnFailedEvent,
		Outcome:  model.AuditOutcomeFailure,
		Severity: model.AuditSeverityNotice,
		Actor:    actor,
		Reason:   reason,
		Details:  details,
	})
}
