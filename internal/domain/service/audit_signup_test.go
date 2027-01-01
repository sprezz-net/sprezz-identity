package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditedSignup(t *testing.T) (*signupWorld, *recordingEvent) {
	t.Helper()
	w := newSignupWorld(t)
	sink := &recordingEvent{}
	w.svc.WithEvent(sink)
	return w, sink
}

// A new account is published with the account named by its id, and with nothing the person typed.
func TestAudit_ASignUpIsPublishedWithTheAccountAndNotWhatWasTyped(t *testing.T) {
	w, sink := auditedSignup(t)

	profile, err := w.register(func(c *port.RegisterUserCommand) {
		c.Username, c.Email, c.Password = "typed-username", "typed@example.com", "typed-password-1"
	})

	require.NoError(t, err)
	e := sink.only(t, model.SignUpEvent)
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, w.tenant.ID, e.TenantID)
	assert.Equal(t, profile.ID.String(), e.Actor.ID)
	assert.Equal(t, profile.ID.String(), e.Target.ID)
	assert.Equal(t, w.provider.ID.String(), e.Details["provider_id"])
	assert.Equal(t, string(model.LifecycleActivated), e.Details["lifecycle_state"])
	for _, v := range append([]string{e.Reason, e.Actor.ID, e.Target.ID}, mapValues(e.Details)...) {
		assert.NotContains(t, v, "typed-username")
		assert.NotContains(t, v, "typed@example.com")
		assert.NotContains(t, v, "typed-password-1")
	}
	assert.Empty(t, sink.ofTypeIn(model.SignUpFailedEvent))
}

// Each way a sign-up is refused has its own reason, and the answer to the person is as before.
func TestAudit_EachRefusedSignUpHasItsOwnReason(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(w *signupWorld, t *testing.T)
		change  func(*port.RegisterUserCommand)
		reason  string
		is      error
	}{
		{"registration closed", func(w *signupWorld, t *testing.T) { w.closeSignup(t) }, nil, "registration_disabled", port.ErrRegistrationDisabled},
		{"a provider that is not a local directory", func(w *signupWorld, t *testing.T) {
			w.provider = w.addProvider(t, "sso", model.OpenIDConnectIDPType, true, w.partID)
		}, nil, "registration_disabled", port.ErrRegistrationDisabled},
		{"a provider the tenant does not have", nil, func(c *port.RegisterUserCommand) { c.ProviderID = uuid.New() }, "provider_unavailable", port.ErrIdentityProviderNotFound},
		{"a username that is taken", func(w *signupWorld, t *testing.T) {
			_, err := w.register(nil)
			require.NoError(t, err)
		}, func(c *port.RegisterUserCommand) { c.Email = "someone-else@example.com" }, "username_taken", port.ErrUsernameAlreadyExists},
		{"an email that is taken", func(w *signupWorld, t *testing.T) {
			_, err := w.register(nil)
			require.NoError(t, err)
		}, func(c *port.RegisterUserCommand) { c.Username = "another-name" }, "email_taken", port.ErrEmailAlreadyExists},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, sink := auditedSignup(t)
			if tt.prepare != nil {
				tt.prepare(w, t)
			}
			sink.reset()

			_, err := w.register(tt.change)

			require.ErrorIs(t, err, tt.is)
			e := sink.only(t, model.SignUpFailedEvent)
			assert.Equal(t, tt.reason, e.Reason)
			assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
			assert.Equal(t, model.AuditActorAnonymous, e.Actor.Kind, "nobody was created, so nobody is named")
			assert.Empty(t, sink.ofTypeIn(model.SignUpEvent))
		})
	}
}

// An invalid form names the fields that were wrong and never what was typed into them: one of them is a password.
func TestAudit_AnInvalidSignUpNamesTheFieldsAndNeverTheirContent(t *testing.T) {
	w, sink := auditedSignup(t)

	_, err := w.register(func(c *port.RegisterUserCommand) { c.Username, c.Email, c.Password = "<b>bad</b>", "", "short" })

	var invalid *port.ValidationError
	require.ErrorAs(t, err, &invalid)
	e := sink.only(t, model.SignUpFailedEvent)
	assert.Equal(t, "validation_failed", e.Reason)
	assert.Equal(t, "email,password,username", e.Details["fields"], "sorted, so that the same mistakes give the same event")
	for _, v := range append([]string{e.Reason}, mapValues(e.Details)...) {
		assert.NotContains(t, v, "<b>")
		assert.NotContains(t, v, "short")
	}
}

func TestAudit_ASignUpToAnInactiveTenantIsRefusedWithTheReasonOfTheTenant(t *testing.T) {
	w, sink := auditedSignup(t)
	w.tenant.IsActive = false
	require.NoError(t, w.storage.CreateTenant(context.Background(), w.tenant))

	_, err := w.register(nil)

	require.ErrorIs(t, err, port.ErrTenantInactive)
	assert.Equal(t, "tenant_inactive", sink.only(t, model.SignUpFailedEvent).Reason)
}

// A fault of the storage is not a person signing up wrongly.
func TestAudit_AFaultOfTheStorageIsNotARefusedSignUp(t *testing.T) {
	reason, fields := signUpFailureReason(assert.AnError)

	assert.Empty(t, reason)
	assert.Empty(t, fields)
}

func TestAudit_ASignUpServiceWithoutASinkStillWorks(t *testing.T) {
	w := newSignupWorld(t)

	_, err := w.register(nil)

	require.NoError(t, err)
}

func TestAudit_ARefusedSignUpIsNoisyAndACompletedOneIsNot(t *testing.T) {
	assert.Equal(t, model.AuditRetentionNoisy, model.SignUpFailedEvent.RetentionClass())
	assert.Equal(t, model.AuditRetentionStandard, model.SignUpEvent.RetentionClass())
}
