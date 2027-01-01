package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingEvent keeps what is published, so a test can say what a service reported.
type recordingEvent struct {
	mu     sync.Mutex
	events []port.AuditEvent
}

func (r *recordingEvent) Publish(_ context.Context, e port.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

// reset forgets what was published, so that a test can set a scene up through the service and then look at one action.
func (r *recordingEvent) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
}

func (r *recordingEvent) types() []model.AuditEventType {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.AuditEventType, 0, len(r.events))
	for _, e := range r.events {
		out = append(out, e.Type)
	}
	return out
}

// ofTypeIn is every event of a type, in the order they were published.
func (r *recordingEvent) ofTypeIn(kind model.AuditEventType) []port.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []port.AuditEvent
	for _, e := range r.events {
		if e.Type == kind {
			found = append(found, e)
		}
	}
	return found
}

func (r *recordingEvent) only(t *testing.T, kind model.AuditEventType) port.AuditEvent {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []port.AuditEvent
	for _, e := range r.events {
		if e.Type == kind {
			found = append(found, e)
		}
	}
	require.Len(t, found, 1, "events of type %s in %v", kind, r.events)
	return found[0]
}

func newAuditedLocalAuth(t *testing.T) (*localAuthFixture, *recordingEvent) {
	t.Helper()
	f := newLocalAuthFixture(t)
	sink := &recordingEvent{}
	f.svc.WithEvent(sink)
	return f, sink
}

// wrongPasswordWorld is an account whose password is not the one presented, with the given lockout threshold.
func wrongPasswordWorld(f *localAuthFixture, maxFailed, failedSoFar int) {
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true, Config: model.IdentityProviderConfig{MaxFailedVerificationCount: maxFailed, PasswordBlockedTime: 60}}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash", FailedVerificationCount: failedSoFar}, nil)
	f.crypto.CompareCredentialMock.Return(false, nil)
	f.storage.UpdatePasswordLockoutStateMock.Return(nil)
}

func TestAudit_AWrongPasswordPublishesAFailedSignOnThatNamesTheAccountAndNotTheTypedName(t *testing.T) {
	f, sink := newAuditedLocalAuth(t)
	wrongPasswordWorld(f, 5, 0)
	f.cmd.Identifier = "typed-by-mistake-hunter2"

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	require.ErrorIs(t, err, port.ErrInvalidCredentials)
	assert.Equal(t, []model.AuditEventType{model.SignOnFailedEvent}, sink.types())
	e := sink.only(t, model.SignOnFailedEvent)
	assert.Equal(t, f.userID.String(), e.Actor.ID)
	assert.Equal(t, auditReasonBadPassword, e.Reason)
	assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
	for k, v := range e.Details {
		assert.NotContains(t, v, "hunter2", k)
	}
}

func TestAudit_TheAttemptThatReachesTheLimitAlsoPublishesTheLockout(t *testing.T) {
	f, sink := newAuditedLocalAuth(t)
	wrongPasswordWorld(f, 3, 2)

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	require.ErrorIs(t, err, port.ErrInvalidCredentials)
	assert.ElementsMatch(t, []model.AuditEventType{model.SignOnFailedEvent, model.AccountLockedEvent}, sink.types())
	locked := sink.only(t, model.AccountLockedEvent)
	assert.Equal(t, model.AuditOutcomeDenied, locked.Outcome)
	assert.Equal(t, model.AuditSeverityWarning, locked.Severity)
	assert.Equal(t, f.userID.String(), locked.Actor.ID)
}

func TestAudit_AnAttemptOnALockedAccountIsRecordedWithTheLockedReason(t *testing.T) {
	f, sink := newAuditedLocalAuth(t)
	until := f.clock.Now().Add(10 * time.Minute)
	f.storage.GetIdentityProviderByUUIDMock.Return(&model.IdentityProvider{ID: f.provider, PartitionID: 1, Enabled: true}, nil)
	f.storage.GetPasswordCredentialByProfileIDMock.Return(&model.PasswordCredential{UserProfileID: f.userID, Argon2Hash: "real-hash", BlockedUntil: &until}, nil)
	f.crypto.CompareAgainstDummyMock.Expect("pw").Return()

	_, err := f.svc.AuthenticateLocalCredentials(context.Background(), f.cmd)

	require.ErrorIs(t, err, port.ErrAccountTemporarilyLocked)
	assert.Equal(t, auditReasonLocked, sink.only(t, model.SignOnFailedEvent).Reason)
}
