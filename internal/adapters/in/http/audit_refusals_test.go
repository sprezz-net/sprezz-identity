package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

const refusalAdminDomain = "admin-domain.com"

var refusalAdmin = &model.Tenant{ID: uuid.New(), Domain: refusalAdminDomain, IsActive: true}

// auditedHosts is the host fixture with an audit sink, where the administrative tenant can be found (and counted).
func auditedHosts(t *testing.T) (*hostFixture, *sinkOfEvents, *atomic.Int32) {
	t.Helper()
	ctrl := minimock.NewController(t)
	f := newHostFixture(t)
	sink := &sinkOfEvents{}
	lookups := &atomic.Int32{}
	storage := portmock.NewStorageMock(ctrl)
	storage.ResolveTenantByDomainMock.Optional().Set(func(_ context.Context, domain string) (*model.Tenant, error) {
		lookups.Add(1)
		if domain == refusalAdminDomain {
			return refusalAdmin, nil
		}
		return nil, port.ErrTenantNotFound
	})
	f.adapter.storagePort = storage
	f.adapter.WithAudit(sink)
	return f, sink, lookups
}

// What is asked of a host that is nobody's is in the trail of the administrative tenant: the request has no tenant, and
// whoever guesses tenants is attacking the server.
func TestAuditRefusals_AnUnknownHostIsInTheTrailOfTheAdministrativeTenant(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	rec := f.get("nobody.example.org", discoveryPath)

	require.Equal(t, http.StatusNotFound, rec.Code)
	got := sink.ofType(model.UnknownHostRefusedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, refusalAdmin.ID, got[0].TenantID)
	assert.Equal(t, refusalAdminDomain, got[0].TenantDomain)
	assert.Equal(t, "no_such_tenant", got[0].Reason)
	assert.Equal(t, "nobody.example.org", got[0].Details["host"])
	assert.Equal(t, "203.0.113.7", got[0].Source.IP, "the address comes from the request, through the trusted-proxy rules")
	assert.Equal(t, model.AuditActorAnonymous, got[0].Actor.Kind)
}

func TestAuditRefusals_SomethingThatIsNotAHostHasItsOwnCode(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	f.get("id.example.com,evil.example", discoveryPath)

	got := sink.ofType(model.UnknownHostRefusedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, "not_a_host_name", got[0].Reason)
}

func TestAuditRefusals_AKnownHostPublishesNothing(t *testing.T) {
	f, sink, _ := auditedHosts(t)

	f.get("id.example.com", discoveryPath)

	assert.Empty(t, sink.events)
}

// A refused request must not become a lookup: whoever sends them at will would be asking the database at will.
func TestAuditRefusals_TheAdministrativeTenantIsLookedUpOnceNotOncePerRefusal(t *testing.T) {
	f, sink, lookups := auditedHosts(t)

	for i := 0; i < 20; i++ {
		f.get("nobody.example.org", discoveryPath)
	}

	assert.Equal(t, int32(1), lookups.Load())
	assert.Len(t, sink.ofType(model.UnknownHostRefusedEvent), 20, "the adapter publishes each; the throttle of the process is what merges them")
}

func TestAuditRefusals_WhenTheAdministrativeTenantCannotBeFoundTheLookupIsNotRepeatedEveryRequest(t *testing.T) {
	ctrl := minimock.NewController(t)
	f := newHostFixture(t)
	var lookups atomic.Int32
	storage := portmock.NewStorageMock(ctrl)
	storage.ResolveTenantByDomainMock.Optional().Set(func(context.Context, string) (*model.Tenant, error) {
		lookups.Add(1)
		return nil, errors.New("database down")
	})
	f.adapter.storagePort = storage
	sink := &sinkOfEvents{}
	f.adapter.WithAudit(sink)

	for i := 0; i < 10; i++ {
		f.get("nobody.example.org", discoveryPath)
	}

	assert.Equal(t, int32(1), lookups.Load(), "a minute must pass before the next try")
	got := sink.ofType(model.UnknownHostRefusedEvent)
	require.Len(t, got, 10, "the event still goes out, to the log, without a tenant")
	assert.Equal(t, uuid.Nil, got[0].TenantID)
}

func TestAuditRefusals_AFailedLookupIsTriedAgainAfterAMinute(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	ctrl := minimock.NewController(t)
	fails := true
	storage := portmock.NewStorageMock(ctrl)
	storage.ResolveTenantByDomainMock.Optional().Set(func(context.Context, string) (*model.Tenant, error) {
		if fails {
			return nil, errors.New("down")
		}
		return refusalAdmin, nil
	})
	source := &adminTenantSource{domain: refusalAdminDomain, storage: storage, clock: func() time.Time { return now }}

	assert.Nil(t, source.get(context.Background()))
	fails = false
	assert.Nil(t, source.get(context.Background()), "not yet")
	now = now.Add(adminTenantRetry)
	assert.Equal(t, refusalAdmin, source.get(context.Background()))
	fails = true
	assert.Equal(t, refusalAdmin, source.get(context.Background()), "found once, kept")
}

func TestAuditRefusals_ASourceWithoutWhatItNeedsFindsNothing(t *testing.T) {
	var nilSource *adminTenantSource
	assert.Nil(t, nilSource.get(context.Background()))
	assert.Nil(t, (&adminTenantSource{}).get(context.Background()))
}

func TestAuditRefusals_PublishingWithoutASinkDoesNothing(t *testing.T) {
	g := newRateGate()
	assert.NotPanics(t, func() {
		g.publishForServer(context.Background(), port.AuditEvent{})
		g.auditCrossSite(httptest.NewRequest(http.MethodPost, "/login", nil))
		var none *rateGate
		none.publishForServer(context.Background(), port.AuditEvent{})
		none.auditCrossSite(httptest.NewRequest(http.MethodPost, "/login", nil))
	})
}

func TestAuditRefusals_TheOriginIsReducedToItsHost(t *testing.T) {
	assert.Equal(t, "evil.example.net", originHost("https://evil.example.net/path?x=SECRET#frag"))
	assert.Equal(t, "evil.example.net:8443", originHost("https://evil.example.net:8443"))
	assert.Equal(t, "null", originHost("null"), "a sandboxed page says null")
	assert.Empty(t, originHost(""))
	assert.Empty(t, originHost("://bad"))
	assert.False(t, strings.Contains(originHost("https://u:hunter2@evil.example.net/"), "hunter2"))
}
