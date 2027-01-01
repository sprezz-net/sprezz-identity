package service

import (
	"context"
	"errors"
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

func TestSessionJanitor_NothingExpiredPublishesNothing(t *testing.T) {
	w := newJanitorWorld(t)
	w.session(t, w.acme, model.SSOSessionActive, time.Hour, time.Hour)

	require.NoError(t, w.janitor.Sweep(context.Background()))

	assert.Empty(t, w.sink.types())
}

// A storage that fails publishes nothing: no session is counted that was not removed.
func TestSessionJanitor_AFailingStoragePublishesNothingAndReportsTheError(t *testing.T) {
	storage := portmock.NewStorageMock(minimock.NewController(t))
	storage.SweepExpiredSSOSessionsMock.Return(nil, errors.New("connection reset"))
	sink := &recordingEvent{}

	err := NewSessionJanitor(storage, portmock.NewMockClock(time.Now())).WithEvent(sink).Sweep(context.Background())

	require.ErrorContains(t, err, "connection reset")
	assert.Empty(t, sink.types())
}

func TestSessionJanitor_WithoutASinkItStillSweeps(t *testing.T) {
	w := newJanitorWorld(t)
	w.session(t, w.acme, model.SSOSessionActive, -time.Hour, time.Hour)

	require.NoError(t, NewSessionJanitor(w.storage, portmock.NewMockClock(time.Now())).Sweep(context.Background()))

	again, err := w.storage.SweepExpiredSSOSessions(context.Background())
	require.NoError(t, err)
	assert.Empty(t, again, "the session was removed")
}

// A group with no sessions in it is not an event.
func TestSessionJanitor_AGroupWithACountOfZeroIsNotPublished(t *testing.T) {
	storage := portmock.NewStorageMock(minimock.NewController(t))
	storage.SweepExpiredSSOSessionsMock.Return([]port.ExpiredSessions{{TenantID: uuid.New(), Reason: "idle", Count: 0}}, nil)
	sink := &recordingEvent{}

	require.NoError(t, NewSessionJanitor(storage, portmock.NewMockClock(time.Now())).WithEvent(sink).Sweep(context.Background()))

	assert.Empty(t, sink.types())
}

// The reasons of the event are the ones of the model, which the SQL of the database writes as text.
func TestSessionJanitor_TheReasonsAreTheTextTheDatabaseWrites(t *testing.T) {
	assert.Equal(t, "absolute", model.SessionExpiredAbsolute)
	assert.Equal(t, "idle", model.SessionExpiredIdle)
}
