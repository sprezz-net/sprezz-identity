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

type fakeRetention struct {
	plan   port.AuditMaintenancePlan
	result port.AuditMaintenanceResult
	err    error
}

func (f *fakeRetention) MaintainAuditPartitions(_ context.Context, plan port.AuditMaintenancePlan) (port.AuditMaintenanceResult, error) {
	f.plan = plan
	return f.result, f.err
}

var retentionPolicy = AuditRetentionPolicy{Standard: 400 * 24 * time.Hour, Noisy: 90 * 24 * time.Hour, MonthsAhead: 3}

type retentionWorld struct {
	svc     *AuditRetentionService
	fake    *fakeRetention
	sink    *recordingEvent
	storage *portmock.StorageMock
	clock   *portmock.MockClock
	admin   *model.Tenant
}

func newRetentionWorld(t *testing.T) *retentionWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	w := &retentionWorld{
		fake: &fakeRetention{}, sink: &recordingEvent{}, storage: portmock.NewStorageMock(ctrl),
		clock: portmock.NewMockClock(time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)),
		admin: &model.Tenant{ID: uuid.New(), Domain: "admin.example.com"},
	}
	w.svc = NewAuditRetentionService(w.fake, w.storage, w.sink, w.clock, retentionPolicy, "admin.example.com")
	return w
}

func (w *retentionWorld) knowTenants(tenants ...*model.Tenant) {
	w.storage.ResolveTenantByDomainMock.Return(w.admin, nil)
	w.storage.ResolveTenantByUUIDMock.Set(func(_ context.Context, id uuid.UUID) (*model.Tenant, error) {
		for _, tn := range tenants {
			if tn.ID == id {
				return tn, nil
			}
		}
		return nil, port.ErrTenantNotFound
	})
}

func TestAuditRetention_EachClassGetsItsOwnCutoffAndTheMonthsAheadAreAsked(t *testing.T) {
	w := newRetentionWorld(t)

	_, err := w.svc.Maintain(context.Background())

	require.NoError(t, err)
	now := w.clock.Now()
	assert.Equal(t, now, w.fake.plan.Now)
	assert.Equal(t, 3, w.fake.plan.MonthsAhead)
	assert.Equal(t, now.Add(-400*24*time.Hour), w.fake.plan.Cutoffs[model.AuditRetentionStandard])
	assert.Equal(t, now.Add(-90*24*time.Hour), w.fake.plan.Cutoffs[model.AuditRetentionNoisy])
}

func TestAuditRetention_NothingIsPublishedWhenNothingWasDropped(t *testing.T) {
	w := newRetentionWorld(t)

	result, err := w.svc.Maintain(context.Background())

	require.NoError(t, err)
	assert.Zero(t, result.PartitionsDropped)
	assert.Empty(t, w.sink.types(), "an idle run says nothing")
}

func TestAuditRetention_EveryTenantThatLostEventsIsToldInItsOwnTrail(t *testing.T) {
	w := newRetentionWorld(t)
	a := &model.Tenant{ID: uuid.New(), Domain: "a.example.com"}
	b := &model.Tenant{ID: uuid.New(), Domain: "b.example.com"}
	w.knowTenants(a, b)
	w.fake.result = port.AuditMaintenanceResult{PartitionsDropped: 3, Purged: []port.PurgedAudit{
		{TenantID: a.ID, Class: model.AuditRetentionStandard, Rows: 10},
		{TenantID: a.ID, Class: model.AuditRetentionNoisy, Rows: 5},
		{TenantID: b.ID, Class: model.AuditRetentionNoisy, Rows: 7},
	}}

	_, err := w.svc.Maintain(context.Background())

	require.NoError(t, err)
	require.Len(t, w.sink.events, 2)
	byTenant := map[uuid.UUID]port.AuditEvent{}
	for _, e := range w.sink.events {
		assert.Equal(t, model.AuditRetentionPurgedEvent, e.Type)
		assert.Equal(t, model.AuditActorSystem, e.Actor.Kind)
		byTenant[e.TenantID] = e
	}
	assert.Equal(t, "10", byTenant[a.ID].Details["standard_events"])
	assert.Equal(t, "5", byTenant[a.ID].Details["noisy_events"])
	assert.Equal(t, "7", byTenant[b.ID].Details["noisy_events"])
	assert.Equal(t, "0", byTenant[b.ID].Details["standard_events"])
	assert.Equal(t, "b.example.com", byTenant[b.ID].TenantDomain)
	assert.NotContains(t, byTenant[a.ID].Details, "scope")
}
