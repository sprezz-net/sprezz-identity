package http

import (
	"net/http"
	"testing"

	"sprezz-identity/internal/domain/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The console has its own cross-site guard, ahead of the check of the session. A refusal there is published in the trail of
// the tenant of the request, which for the console is the tenant being administered.
func TestAuditRefusals_ACrossSiteMutationOfTheConsoleIsPublished(t *testing.T) {
	f := newAdminGuardFixture(t)
	sink := &sinkOfEvents{}
	f.adapter.WithAudit(sink)

	rec := f.do(http.MethodPost, "/admin/applications/app-1/toggle-status", func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Origin", "https://evil.example.net/x?token=SECRET")
	})

	require.Equal(t, http.StatusForbidden, rec.Code)
	got := sink.ofType(model.CrossSiteRequestRefusedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, f.tenantID, got[0].TenantID)
	assert.Equal(t, "sec_fetch_site_cross_site", got[0].Reason)
	assert.Equal(t, "evil.example.net", got[0].Details["origin_host"])
	assert.Equal(t, "/admin/applications/app-1/toggle-status", got[0].Details["path"])
	for _, v := range got[0].Details {
		assert.NotContains(t, v, "SECRET")
	}
}

func TestAuditRefusals_AMutationFromTheConsoleItselfPublishesNothing(t *testing.T) {
	f := newAdminGuardFixture(t)
	sink := &sinkOfEvents{}
	f.adapter.WithAudit(sink)

	f.do(http.MethodPost, "/admin/applications/app-1/toggle-status", func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	})

	assert.Empty(t, sink.ofType(model.CrossSiteRequestRefusedEvent))
}
