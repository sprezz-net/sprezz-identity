package crypto

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type keyEvents struct {
	mu     sync.Mutex
	events []port.AuditEvent
}

func (k *keyEvents) Publish(_ context.Context, e port.AuditEvent) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.events = append(k.events, e)
	return nil
}

func (k *keyEvents) ofType(kind model.AuditEventType) []port.AuditEvent {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []port.AuditEvent
	for _, e := range k.events {
		if e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

func auditedRotationWorld(t *testing.T) (*rotationWorld, *keyEvents) {
	t.Helper()
	w := newRotationWorld(t)
	sink := &keyEvents{}
	require.NoError(t, WithAudit(sink)(w.signer))
	return w, sink
}

func TestJWTSigner_Audit_StagingTheNextKeysIsPublishedInTheLogOfThatTenantWithKeyIdsOnly(t *testing.T) {
	w, sink := auditedRotationWorld(t)
	w.clock.Advance(testPolicy.RotationInterval)

	w.maintain()

	got := sink.ofType(model.SigningKeyStagedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, w.tenantID(), got[0].TenantID)
	// The fixture gives several domains the one tenant id (a tenant has one domain in production), so what is checked is
	// that the domain is one of the tenant's: it is kept in the row, and outlives the tenant.
	assert.Contains(t, []string{"auth.example.com", "test-tenant.com", "default"}, got[0].TenantDomain)
	assert.Equal(t, model.AuditActorSystem, got[0].Actor.Kind)
	staged := kidsOfKeys(w.stagedKeys())
	for _, kid := range staged {
		assert.Contains(t, got[0].Details["kids"], kid)
	}
	assert.Equal(t, w.clock.Now().Add(testPolicy.LeadTime).UTC().Format(time.RFC3339), got[0].Details["activates_at"])
	for key, value := range got[0].Details {
		assert.False(t, model.IsDeniedAuditKey(key), key)
		assert.False(t, strings.Contains(value, "PRIVATE"), "no key material is recorded")
	}
}

func TestJWTSigner_Audit_AKeyThatStartsSigningIsPublishedAsARotation(t *testing.T) {
	w, sink := auditedRotationWorld(t)
	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)

	w.maintain()

	got := sink.ofType(model.SigningKeyActivatedEvent)
	require.Len(t, got, 1)
	assert.Equal(t, strconv.Itoa(keysPerTenant), got[0].Details["keys"], "one key per algorithm started signing")
	assert.Equal(t, model.AuditSeverityNotice, got[0].Severity)
}

func TestJWTSigner_Audit_RetiringKeysIsPublishedAndAnIdleRunPublishesNothing(t *testing.T) {
	w, sink := auditedRotationWorld(t)

	w.maintain()
	assert.Empty(t, sink.events, "a run that did nothing reports nothing")

	w.clock.Advance(testPolicy.RotationInterval)
	w.maintain()
	w.clock.Advance(testPolicy.LeadTime)
	w.maintain()
	w.clock.Advance(testPolicy.Retention)
	w.maintain()

	assert.Len(t, sink.ofType(model.SigningKeyRetiredEvent), 1)
}

func TestJWTSigner_Audit_ASignerWithoutASinkRotatesAsBefore(t *testing.T) {
	w := newRotationWorld(t)
	w.clock.Advance(testPolicy.RotationInterval)

	assert.Equal(t, 1, w.maintain().Staged)
}
