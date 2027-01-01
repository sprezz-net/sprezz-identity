package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditedRefreshWorld(t *testing.T) (*refreshWorld, *recordingEvent) {
	t.Helper()
	w := newRefreshWorld(t)
	w.allowSessionRevocation(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	return w, sink
}

// A refresh token that is used twice means two parties hold it. It is the clearest sign of a stolen token there is, so it is
// published as critical, with what an investigator needs to find the tokens and the sign-in that were affected.
func TestAudit_ReusingARefreshTokenIsPublishedAsCritical(t *testing.T) {
	w, sink := auditedRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)
	assert.NotContains(t, sink.types(), model.RefreshTokenReuseDetectedEvent, "a normal rotation is an issuance, not a reuse")

	_, err = w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant)
	e := sink.only(t, model.RefreshTokenReuseDetectedEvent)
	assert.Equal(t, model.AuditSeverityCritical, e.Severity)
	assert.Equal(t, model.AuditOutcomeDenied, e.Outcome)
	assert.Equal(t, "token_already_used", e.Reason)
	assert.Equal(t, refreshTestClient, e.ClientID)
	assert.Equal(t, w.userID.String(), e.Target.ID, "the person whose session was ended")
	assert.Equal(t, w.tenant.ID, e.TenantID)
	assert.Equal(t, w.tenant.Domain, e.TenantDomain)
	assert.NotEmpty(t, e.Details["token_family"])
	assert.NotEmpty(t, e.Details["session_id"])
	assert.Equal(t, "true", e.Details["family_revoked"])
	assert.Equal(t, "true", e.Details["session_ended"])
}

// The token is the credential. Neither the whole of it nor a part of it belongs in an event, whatever field it would be in.
func TestAudit_TheReusedRefreshTokenIsNotInTheEvent(t *testing.T) {
	w, sink := auditedRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)

	_, err = w.refresh(first.RefreshToken)

	require.Error(t, err)
	e := sink.only(t, model.RefreshTokenReuseDetectedEvent)
	sanitized := e.Sanitized()
	for _, field := range []string{e.Reason, e.Actor.ID, e.Target.ID, e.ClientID, e.Target.Kind} {
		assert.NotContains(t, field, first.RefreshToken)
	}
	for key, value := range sanitized.Details {
		assert.NotContains(t, value, first.RefreshToken, key)
		assert.NotContains(t, value, first.RefreshToken[:8], "not a part of it either: %s", key)
	}
}

// Revoking the family deletes its tokens, so the first replay is the one that is detected: later attempts with the same
// token find nothing and are refused as an unknown token. That is one event per theft, not one per attempt, and the
// attempts after it are refused all the same.
func TestAudit_OnlyTheFirstReplayIsAReuseBecauseTheFamilyIsGoneAfterIt(t *testing.T) {
	w, sink := auditedRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	child, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)

	_, err = w.refresh(first.RefreshToken)
	require.ErrorIs(t, err, port.ErrInvalidGrant)
	_, err = w.refresh(first.RefreshToken)
	require.ErrorIs(t, err, port.ErrInvalidGrant, "refused again")
	_, err = w.refresh(child.RefreshToken)
	require.ErrorIs(t, err, port.ErrInvalidGrant, "and the child of the family is gone too: the real holder signs in again")

	assert.Len(t, sink.ofTypeIn(model.RefreshTokenReuseDetectedEvent), 1)
}

// A token presented by another client, or one that has expired, is refused but is not a reuse: nothing was replayed.
func TestAudit_ARefusedRefreshThatIsNotAReplayPublishesNoReuse(t *testing.T) {
	w, sink := auditedRefreshWorld(t)
	first := w.signIn("openid", "offline_access")

	_, err := w.svc.RotateRefreshToken(context.Background(), port.RotateRefreshTokenCommand{
		TenantID: w.tenant.ID, ClientID: "another-client", RefreshToken: first.RefreshToken,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
	require.ErrorIs(t, err, port.ErrInvalidGrant)
	_, err = w.refresh("not-a-token")
	require.ErrorIs(t, err, port.ErrInvalidGrant)

	assert.NotContains(t, sink.types(), model.RefreshTokenReuseDetectedEvent)
	assert.Len(t, sink.ofTypeIn(model.IssueTokenFailedEvent), 2, "they are refusals, and are published as such")
}

// A family that cannot be revoked is the worst case, and it must be in the trail as a failure and not as a success.
func TestAudit_AFamilyThatCouldNotBeRevokedIsReportedAsAFailure(t *testing.T) {
	w, sink := auditedRefreshWorld(t)
	first := w.signIn("openid", "offline_access")
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)
	w.svc.storage = failingFamilyRevocation{Storage: w.storage}

	_, err = w.refresh(first.RefreshToken)

	require.ErrorIs(t, err, port.ErrInvalidGrant, "the client is refused all the same")
	e := sink.only(t, model.RefreshTokenReuseDetectedEvent)
	assert.Equal(t, model.AuditOutcomeFailure, e.Outcome)
	assert.Equal(t, "false", e.Details["family_revoked"])
}

type failingFamilyRevocation struct{ port.Storage }

func (failingFamilyRevocation) RevokeRefreshTokenFamily(context.Context, string) error {
	return assert.AnError
}

func TestAudit_ServiceWithoutASinkStillRefusesAReplay(t *testing.T) {
	w := newRefreshWorld(t)
	w.allowSessionRevocation(t)
	first := w.signIn("openid", "offline_access")
	_, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)

	_, err = w.refresh(first.RefreshToken)

	assert.ErrorIs(t, err, port.ErrInvalidGrant)
}
