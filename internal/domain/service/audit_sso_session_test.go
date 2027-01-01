package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// auditedFlow is a flow fixture whose session service publishes to a recording sink.
func auditedFlow(t *testing.T) (*flowFixture, *recordingEvent) {
	t.Helper()
	f := newFlowFixture(t)
	sink := &recordingEvent{}
	f.svc.WithEvent(sink)
	return f, sink
}

func (f *flowFixture) promoteAs(t *testing.T, method model.SignOnMethod, ctx context.Context) (*port.CreatedSession, uuid.UUID, error) {
	t.Helper()
	flow := f.start(t, f.partition, nil)
	user, provider := uuid.New(), uuid.New()
	created, err := f.svc.PromoteSession(ctx, port.PromoteSessionCommand{
		TenantID: f.tenantID, SessionID: flow.Session.ID, PartitionID: f.partition.ID,
		UserProfileID: user, IdentityProviderID: provider, ACR: "urn:acr:pw", Method: method,
	})
	return created, user, err
}

// The sign-in is published at the moment its session exists, and says who, how and which session.
func TestAudit_ASignInIsPublishedWhenItsSessionExists(t *testing.T) {
	f, sink := auditedFlow(t)
	ctx := port.WithRequestSource(context.Background(), port.RequestSource{IP: "203.0.113.7", UserAgent: "ua"})

	created, user, err := f.promoteAs(t, "", ctx)

	require.NoError(t, err)
	e := sink.only(t, model.SignOnEvent)
	assert.Equal(t, model.AuditOutcomeSuccess, e.Outcome)
	assert.Equal(t, f.tenantID, e.TenantID)
	assert.Equal(t, model.AuditActorUser, e.Actor.Kind)
	assert.Equal(t, user.String(), e.Actor.ID)
	assert.Equal(t, "password", e.Details["method"], "an empty method is a password sign-in")
	assert.Equal(t, created.Session.ID.String(), e.Details["session_id"])
	assert.Equal(t, "urn:acr:pw", e.ACR)
	assert.Equal(t, "203.0.113.7", e.Source.IP)
}

func TestAudit_EachMethodOfSigningInHasItsEvent(t *testing.T) {
	tests := []struct {
		method model.SignOnMethod
		event  model.AuditEventType
	}{
		{model.SignOnPassword, model.SignOnEvent},
		{model.SignOnSignUp, model.SignOnEvent},
		{model.SignOnFederated, model.FederatedSignOnEvent},
	}
	for _, tt := range tests {
		t.Run(string(tt.method), func(t *testing.T) {
			f, sink := auditedFlow(t)

			_, _, err := f.promoteAs(t, tt.method, context.Background())

			require.NoError(t, err)
			e := sink.only(t, tt.event)
			assert.Equal(t, string(tt.method), e.Details["method"])
		})
	}
}

// The secret of the cookie is the credential of the session. The ID of the session is not, and is what ties the events together.
func TestAudit_ASignInNeverHoldsTheSecretOfTheCookie(t *testing.T) {
	f, sink := auditedFlow(t)

	created, _, err := f.promoteAs(t, "", context.Background())

	require.NoError(t, err)
	e := sink.only(t, model.SignOnEvent)
	for k, v := range e.Details {
		assert.NotContains(t, v, created.Token, k)
	}
	assert.NotContains(t, e.Reason, created.Token)
}

// A sign-in that the credentials allowed and that then produced no session was reported to the user as failed. It is a
// failed sign-on in the trail too, and never a success.
func TestAudit_ASignInWithoutASessionIsAFailedSignOnAndNotASuccess(t *testing.T) {
	f, sink := auditedFlow(t)
	user := uuid.New()

	_, err := f.svc.PromoteSession(context.Background(), port.PromoteSessionCommand{
		TenantID: f.tenantID, SessionID: uuid.New(), PartitionID: f.partition.ID, UserProfileID: user, Method: model.SignOnFederated,
	})

	require.ErrorIs(t, err, port.ErrSessionNotFound)
	e := sink.only(t, model.SignOnFailedEvent)
	assert.Equal(t, auditReasonSessionNotCreated, e.Reason)
	assert.Equal(t, user.String(), e.Actor.ID)
	assert.Equal(t, "federated", e.Details["method"])
	assert.Empty(t, sink.ofTypeIn(model.SignOnEvent))
	assert.Empty(t, sink.ofTypeIn(model.FederatedSignOnEvent))
}

func TestAudit_ASignInToAnInactiveTenantIsNotASuccess(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl) // strict: nothing is promoted
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{IsActive: false}, nil)
	sink := &recordingEvent{}
	svc := NewSSOSessionService(storage, sessionCrypto(t), portmock.NewMockClock(time.Now()), "production", SSOSessionPolicy{}).WithEvent(sink)

	_, err := svc.PromoteSession(context.Background(), port.PromoteSessionCommand{TenantID: uuid.New(), PartitionID: 1, SessionID: uuid.New()})

	require.ErrorIs(t, err, port.ErrTenantInactive)
	assert.Equal(t, []model.AuditEventType{model.SignOnFailedEvent}, sink.types())
}

// A promoted session cannot be promoted again, so a replay is a refusal and not a second sign-in.
func TestAudit_APromotedSessionIsNotSignedInTwice(t *testing.T) {
	f, sink := auditedFlow(t)
	flow := f.start(t, f.partition, nil)
	cmd := port.PromoteSessionCommand{TenantID: f.tenantID, SessionID: flow.Session.ID, PartitionID: f.partition.ID, UserProfileID: uuid.New()}

	_, first := f.svc.PromoteSession(context.Background(), cmd)
	_, second := f.svc.PromoteSession(context.Background(), cmd)

	require.NoError(t, first)
	require.Error(t, second)
	assert.Len(t, sink.ofTypeIn(model.SignOnEvent), 1)
	assert.Len(t, sink.ofTypeIn(model.SignOnFailedEvent), 1)
}

func TestAudit_ASessionServiceWithoutASinkStillSignsIn(t *testing.T) {
	f := newFlowFixture(t)

	_, _, err := f.promoteAs(t, "", context.Background())

	require.NoError(t, err)
}

func TestAudit_ThePKCEValidationRefusalIsNoisy(t *testing.T) {
	assert.Equal(t, model.AuditRetentionNoisy, model.PKCEValidationFailedEvent.RetentionClass())
}

func TestAudit_TheMethodOfASignInDecidesItsEvent(t *testing.T) {
	assert.Equal(t, model.SignOnEvent, signOnEventOf(""))
	assert.Equal(t, model.FederatedSignOnEvent, signOnEventOf(model.SignOnFederated))
	assert.Equal(t, model.SignOnPassword, signOnMethodOf(port.PromoteSessionCommand{}))
}
