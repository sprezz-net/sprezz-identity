package audit

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeStore struct {
	mu     sync.Mutex
	events []port.AuditEvent
	err    error
	block  chan struct{}
}

func (f *fakeStore) AppendAuditEvent(_ context.Context, e port.AuditEvent) error {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, e)
	return nil
}

func (f *fakeStore) ListAuditEvents(context.Context, port.AuditQuery) ([]port.AuditEvent, error) {
	return nil, nil
}

func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.events)
}

var testNow = time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

func event(kind model.AuditEventType) port.AuditEvent {
	return port.AuditEvent{EventID: uuid.New(), TenantID: uuid.New(), Type: kind}
}

func TestSlogPublisher_WritesOneStructuredLineWithTheTimeOfTheClock(t *testing.T) {
	var out bytes.Buffer
	p := NewSlogPublisher(slog.New(slog.NewJSONHandler(&out, nil)), portmock.NewMockClock(testNow))
	e := event(model.AccountLockedEvent)
	e.Severity = model.AuditSeverityWarning
	e.Source = port.RequestSource{IP: "203.0.113.9"}

	require.NoError(t, p.Publish(context.Background(), e))

	line := out.String()
	assert.Contains(t, line, `"event_type":"AccountLockedEvent"`)
	assert.Contains(t, line, `"ip":"203.0.113.9"`)
	assert.Contains(t, line, `"level":"WARN"`)
	assert.Contains(t, line, `"occurred_at":"2026-05-01T10:00:00Z"`)
	assert.Equal(t, 1, bytes.Count(out.Bytes(), []byte("\n")))
}

func TestSlogPublisher_NeverWritesACredential(t *testing.T) {
	var out bytes.Buffer
	p := NewSlogPublisher(slog.New(slog.NewJSONHandler(&out, nil)), portmock.NewMockClock(testNow))
	e := event(model.IssueTokenEvent)
	e.Details = map[string]string{"refresh_token": "rt-secret-value", "limit": "x", "note": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"}
	e.Changes = []model.AttributeChange{{Attribute: "password", Old: "old-pw-value", New: "new-pw-value"}}
	e.Reason = "line one\nforged line"

	require.NoError(t, p.Publish(context.Background(), e))

	for _, secret := range []string{"rt-secret-value", "old-pw-value", "new-pw-value", "eyJhbGci"} {
		assert.NotContains(t, out.String(), secret)
	}
	assert.Equal(t, 1, bytes.Count(out.Bytes(), []byte("\n")), "a newline in a value cannot start another line")
}

func TestStorePublisher_AnEventThatMattersIsWrittenBeforePublishReturnsAndAFailureIsReturned(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &fakeStore{}
	p := NewStorePublisher(ctx, store, portmock.NewMockClock(testNow), 4)

	require.NoError(t, p.Publish(ctx, event(model.SigningKeyActivatedEvent)))
	require.Equal(t, 1, store.count())
	assert.Equal(t, testNow, store.events[0].OccurredAt)
	assert.Equal(t, model.AuditOutcomeSuccess, store.events[0].Outcome)

	store.err = errors.New("db down")
	assert.Error(t, p.Publish(ctx, event(model.AccountLockedEvent)))
	assert.Equal(t, uint64(1), p.Failed())
}

func TestStorePublisher_NoisyEventsAreWrittenInTheBackgroundAndDroppedWhenTheQueueIsFull(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &fakeStore{block: make(chan struct{})}
	p := NewStorePublisher(ctx, store, portmock.NewMockClock(testNow), 2)

	// the writer is stuck on the first event it took, two wait in the queue, and the rest are dropped: the caller is
	// never held up. Whether the writer had taken the first one yet is a matter of timing, so the number written is
	// two or three; what always holds is that every event is either written or counted as dropped.
	const published = 10
	for i := 0; i < published; i++ {
		require.NoError(t, p.Publish(ctx, event(model.RateLimitExceededEvent)))
	}
	assert.GreaterOrEqual(t, p.Dropped(), uint64(published-3))
	assert.Equal(t, 0, store.count())

	close(store.block)
	require.Eventually(t, func() bool { return uint64(store.count())+p.Dropped() == published }, 2*time.Second, 5*time.Millisecond)
	cancel()
}

func TestStorePublisher_QueuedEventsAreFlushedWhenTheContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &fakeStore{}
	p := NewStorePublisher(ctx, store, portmock.NewMockClock(testNow), 8)
	require.NoError(t, p.Publish(ctx, event(model.ClientAuthenticationFailedEvent)))

	cancel()

	require.Eventually(t, func() bool { return store.count() == 1 }, 2*time.Second, 5*time.Millisecond)
}

func TestStorePublisher_StoresACleanedEvent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &fakeStore{}
	p := NewStorePublisher(ctx, store, portmock.NewMockClock(testNow), 4)
	e := event(model.ApplicationSecretRotatedEvent)
	e.Details = map[string]string{"client_secret": "plaintext", "client": "app"}

	require.NoError(t, p.Publish(ctx, e))

	assert.Equal(t, map[string]string{"client": "app"}, store.events[0].Details)
}

func TestCompositePublisher_TriesEverySinkAndReturnsTheFirstFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	logSink := NewSlogPublisher(slog.New(slog.NewJSONHandler(&out, nil)), portmock.NewMockClock(testNow))
	store := &fakeStore{err: errors.New("db down")}
	c := NewCompositePublisher(logSink, NewStorePublisher(ctx, store, portmock.NewMockClock(testNow), 4))

	err := c.Publish(ctx, event(model.AdminUserDeletedEvent))

	require.Error(t, err)
	assert.Contains(t, out.String(), "AdminUserDeletedEvent", "the log has the event even when the store failed")
}
