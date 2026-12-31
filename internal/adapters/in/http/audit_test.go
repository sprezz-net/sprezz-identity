package http

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sinkOfEvents keeps what the adapter publishes.
type sinkOfEvents struct {
	mu     sync.Mutex
	events []port.AuditEvent
}

func (s *sinkOfEvents) Publish(_ context.Context, e port.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func (s *sinkOfEvents) ofType(kind model.AuditEventType) []port.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []port.AuditEvent
	for _, e := range s.events {
		if e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

func (f *clientAuthFixture) audited() *sinkOfEvents {
	f.limitClientFailures()
	sink := &sinkOfEvents{}
	f.mw.rates.audit = sink
	return sink
}

func TestAudit_AWrongSecretPublishesAClientAuthenticationFailureThatHoldsNoSecret(t *testing.T) {
	f := newClientAuthFixture(t)
	sink := f.audited()
	f.crypto.CompareCredentialMock.Return(false, nil)

	rec := f.postFormFrom("203.0.113.7:1", "known", "guess-s3cret-value")

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	got := sink.ofType(model.ClientAuthenticationFailedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "known", got[0].ClientID)
	assert.Equal(t, "bad_secret", got[0].Reason)
	assert.Equal(t, model.AuditActorClient, got[0].Actor.Kind)
	for k, v := range got[0].Details {
		assert.NotContains(t, v, "guess-s3cret-value", k)
	}
}

func TestAudit_EveryKindOfClientRefusalHasItsOwnReasonInTheEventAndNoneInTheAnswer(t *testing.T) {
	tests := []struct {
		name   string
		reason string
		do     func(f *clientAuthFixture)
	}{
		{"unknown client", "unknown_client", func(f *clientAuthFixture) { f.postForm("nobody", "s") }},
		{"wrong method", "method_mismatch", func(f *clientAuthFixture) { f.postBasic("known", "s") }},
		{"no stored secret", "missing_secret", func(f *clientAuthFixture) { f.postForm("nosecret", "s") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newClientAuthFixture(t)
			sink := f.audited()
			f.crypto.CompareAgainstDummyMock.Return()

			tt.do(f)

			got := sink.ofType(model.ClientAuthenticationFailedEvent)
			require.Len(t, got, 1)
			assert.Equal(t, tt.reason, got[0].Reason)
		})
	}
}

func TestAudit_ASuccessfulClientAuthenticationPublishesNothing(t *testing.T) {
	f := newClientAuthFixture(t)
	sink := f.audited()
	f.crypto.CompareCredentialMock.Return(true, nil)

	rec := f.postForm("known", "right")

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, sink.events)
}

func TestAudit_ARateLimitRefusalIsPublishedWithTheNameOfTheLimitAndNotItsKey(t *testing.T) {
	f := newClientAuthFixture(t)
	sink := f.audited()
	f.crypto.CompareCredentialMock.Return(false, nil)

	f.postFormFrom("203.0.113.7:1", "known", "g1")
	f.postFormFrom("203.0.113.7:2", "known", "g2")
	limited := f.postFormFrom("203.0.113.7:3", "known", "g3")

	require.Equal(t, http.StatusTooManyRequests, limited.Code)
	got := sink.ofType(model.RateLimitExceededEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "client_auth_failure", got[0].Details["limit"])
	assert.NotEmpty(t, got[0].Details["retry_after_seconds"])
	assert.Equal(t, model.AuditOutcomeDenied, got[0].Outcome)
	for _, v := range got[0].Details {
		assert.NotContains(t, v, "203.0.113.7", "the key of a limit holds the address and the name of the client")
		assert.NotContains(t, v, "known")
	}
}

func TestAudit_TheEventOfARefusalNamesTheTenantOfTheRequest(t *testing.T) {
	g, _ := gateWith(tight())
	sink := &sinkOfEvents{}
	g.audit = sink
	tenant := &model.Tenant{ID: uuid.New(), Domain: "tenant.example.com"}
	ctx := context.WithValue(context.Background(), TenantContextKey, tenant)

	g.refused(ctx, "login", 0)

	got := sink.ofType(model.RateLimitExceededEvent)
	require.Len(t, got, 1)
	assert.Equal(t, tenant.ID, got[0].TenantID)
	assert.Equal(t, "tenant.example.com", got[0].TenantDomain)
}

func TestAudit_ARateGateWithoutASinkOnlyLogs(t *testing.T) {
	g, _ := gateWith(tight())
	assert.NotPanics(t, func() { g.refused(context.Background(), "login", 0) })
	var nilGate *rateGate
	assert.NotPanics(t, func() { nilGate.publish(context.Background(), port.AuditEvent{}) })
}
