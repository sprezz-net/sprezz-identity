package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditRetention_WhatWasDroppedOfDeletedTenantsIsToldOnceInTheAdminTrail(t *testing.T) {
	w := newRetentionWorld(t)
	w.knowTenants() // nobody exists any more
	w.fake.result = port.AuditMaintenanceResult{PartitionsDropped: 1, Purged: []port.PurgedAudit{
		{TenantID: uuid.New(), Class: model.AuditRetentionStandard, Rows: 4},
		{TenantID: uuid.New(), Class: model.AuditRetentionNoisy, Rows: 6},
	}}

	_, err := w.svc.Maintain(context.Background())

	require.NoError(t, err)
	require.Len(t, w.sink.events, 1, "one event for all of them, not one per vanished tenant")
	e := w.sink.events[0]
	assert.Equal(t, w.admin.ID, e.TenantID)
	assert.Equal(t, "deleted_tenants", e.Details["scope"])
	assert.Equal(t, "4", e.Details["standard_events"])
	assert.Equal(t, "6", e.Details["noisy_events"])
}

func TestAuditRetention_AFailedMaintenanceIsReturnedAndSaysNothing(t *testing.T) {
	w := newRetentionWorld(t)
	w.fake.err = errors.New("db down")

	_, err := w.svc.Maintain(context.Background())

	require.Error(t, err)
	assert.ErrorContains(t, err, "db down")
	assert.Empty(t, w.sink.types())
}

func TestAuditRetention_ANodeThatCouldNotTakeTheLockHasNothingToSay(t *testing.T) {
	w := newRetentionWorld(t)
	w.fake.result = port.AuditMaintenanceResult{Skipped: true}

	result, err := w.svc.Maintain(context.Background())

	require.NoError(t, err)
	assert.True(t, result.Skipped)
	assert.Empty(t, w.sink.types())
}

func TestAuditRetentionPolicy_Validate(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name    string
		policy  AuditRetentionPolicy
		message string
	}{
		{"fine", retentionPolicy, ""},
		{"equal classes are fine", AuditRetentionPolicy{Standard: 90 * day, Noisy: 90 * day, MonthsAhead: 1}, ""},
		{"standard too short", AuditRetentionPolicy{Standard: day, Noisy: day, MonthsAhead: 3}, "at least"},
		{"noisy too short", AuditRetentionPolicy{Standard: 400 * day, Noisy: time.Hour, MonthsAhead: 3}, "at least"},
		{"noisy longer than standard", AuditRetentionPolicy{Standard: 60 * day, Noisy: 90 * day, MonthsAhead: 3}, "not be longer"},
		{"no months ahead", AuditRetentionPolicy{Standard: 400 * day, Noisy: 90 * day}, "ahead"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.policy.Validate()
			if tt.message == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.message)
		})
	}
}

type fakeProtection struct {
	exposures []string
	err       error
}

func (f fakeProtection) AuditTrailExposures(context.Context) ([]string, error) {
	return f.exposures, f.err
}

func TestWarnIfExposed(t *testing.T) {
	assert.Empty(t, WarnIfExposed(context.Background(), fakeProtection{}), "a protected trail is not warned about")
	assert.Equal(t, []string{"update", "delete"}, WarnIfExposed(context.Background(), fakeProtection{exposures: []string{"update", "delete"}}))
	assert.Nil(t, WarnIfExposed(context.Background(), fakeProtection{err: errors.New("no")}), "a check that fails is not mistaken for an answer")
}
