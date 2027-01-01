package service

import (
	"context"
	"errors"
	"slices"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// Reasons of a refused sign-up. They are codes, and none of them holds anything the person typed.
const (
	auditReasonValidationFailed  = "validation_failed"
	auditReasonSignUpDisabled    = "registration_disabled"
	auditReasonUsernameTaken     = "username_taken"
	auditReasonEmailTaken        = "email_taken"
	auditReasonProviderNotLocal  = "provider_unavailable"
	auditDetailValidationFields  = "fields"
	auditDetailLifecycleOfNewAcc = "lifecycle_state"
)

// WithEvent gives the service the place where sign-ups are published. Without one nothing is.
func (s *UserRegistrationService) WithEvent(e port.Event) *UserRegistrationService {
	s.event = e
	return s
}

// signUpFailureReason is the reason code of a refused sign-up, and the names of the fields when the form was invalid. A reason
// is empty for an error that is not a refusal: a fault of the storage is not somebody signing up wrongly.
func signUpFailureReason(err error) (string, []string) {
	var invalid *port.ValidationError
	switch {
	case errors.As(err, &invalid):
		fields := make([]string, 0, len(invalid.Fields))
		for name := range invalid.Fields {
			fields = append(fields, name)
		}
		slices.Sort(fields)
		return auditReasonValidationFailed, fields
	case errors.Is(err, port.ErrTenantInactive):
		return auditReasonTenantInactive, nil
	case errors.Is(err, port.ErrRegistrationDisabled):
		return auditReasonSignUpDisabled, nil
	case errors.Is(err, port.ErrUsernameAlreadyExists):
		return auditReasonUsernameTaken, nil
	case errors.Is(err, port.ErrEmailAlreadyExists):
		return auditReasonEmailTaken, nil
	case errors.Is(err, port.ErrIdentityProviderNotFound):
		return auditReasonProviderNotLocal, nil
	}
	return "", nil
}

// auditSignedUp publishes an account that was created by the person it is for. The account is named by its id, and never by the
// username or the email: they are in the profile, which is where they belong. The state says whether the person can sign in
// now or waits for approval.
func (s *UserRegistrationService) auditSignedUp(ctx context.Context, cmd port.RegisterUserCommand, profile *model.UserProfile) {
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.SignUpEvent,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityInfo,
		Actor:    port.AuditActor{Kind: model.AuditActorUser, ID: profile.ID.String()},
		Target:   port.AuditTarget{Kind: "user", ID: profile.ID.String()},
		Details: map[string]string{
			"provider_id":                cmd.ProviderID.String(),
			auditDetailLifecycleOfNewAcc: string(profile.LifecycleState),
		},
	})
}

// auditSignUpFailed publishes a sign-up that was refused. It is noisy: anyone can post the form, and "username_taken" is what
// somebody looking for accounts repeats. Nobody is named, since nobody was created. For an invalid form the names of the
// fields that were wrong are recorded, and never what was typed in them (it is a password in one of them).
func (s *UserRegistrationService) auditSignUpFailed(ctx context.Context, cmd port.RegisterUserCommand, err error) {
	reason, fields := signUpFailureReason(err)
	if reason == "" {
		return
	}
	details := map[string]string{"provider_id": cmd.ProviderID.String()}
	if len(fields) > 0 {
		details[auditDetailValidationFields] = strings.Join(fields, ",")
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: cmd.TenantID,
		Type:     model.SignUpFailedEvent,
		Outcome:  model.AuditOutcomeFailure,
		Severity: model.AuditSeverityNotice,
		Actor:    port.AuditActor{Kind: model.AuditActorAnonymous},
		Reason:   reason,
		Details:  details,
	})
}
