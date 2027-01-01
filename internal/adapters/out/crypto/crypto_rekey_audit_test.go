package crypto

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rekeyAdminDomain = "admin.example.com" // the domain newRekeyWorld gives its signers

func auditedRekeyWorld(t *testing.T) (*rekeyWorld, *keyEvents) {
	t.Helper()
	w := newRekeyWorld(t)
	w.addTenant(rekeyAdminDomain)
	sink := &keyEvents{}
	w.rekeyer.WithAudit(sink)
	return w, sink
}

// A run that changes nothing must leave nothing: a dry run that wrote "rekey started" into the trail would be a false record.
func TestRekeyAudit_ADryRunPublishesNothing(t *testing.T) {
	w, sink := auditedRekeyWorld(t)

	w.run(port.RekeyOptions{RotateDEKs: true})

	assert.Empty(t, sink.events)
}

func TestRekeyAudit_ARunThatWritesIsStartedOnceInTheAdministrativeTenant(t *testing.T) {
	w, sink := auditedRekeyWorld(t)

	w.apply(port.RekeyOptions{RotateDEKs: true, RotateSigningKeys: true})

	started := sink.ofType(model.RekeyStartedEvent)
	require.Len(t, started, 1)
	admin, err := w.store.ResolveTenantByDomain(context.Background(), rekeyAdminDomain)
	require.NoError(t, err)
	assert.Equal(t, admin.ID, started[0].TenantID, "a run is a fact of the server, not of one tenant")
	assert.Equal(t, model.AuditActorSystem, started[0].Actor.Kind)
	assert.Equal(t, "true", started[0].Details["rotate_deks"])
	assert.Equal(t, "true", started[0].Details["rotate_signing_keys"])
	assert.Equal(t, "false", started[0].Details["retire_demoted"])
	assert.Equal(t, "true", started[0].Details["previous_master_key"])
	assert.Equal(t, "2", started[0].Details["tenants"], "the tenant of the keys and the administrative one")
}

func TestRekeyAudit_ATenantThatWasChangedIsToldInItsOwnTrailWithCountsOnly(t *testing.T) {
	w, sink := auditedRekeyWorld(t)

	w.apply(port.RekeyOptions{RotateDEKs: true})

	done := sink.ofType(model.RekeyCompletedEvent)
	var mine *port.AuditEvent
	for i := range done {
		if done[i].TenantID == w.tenant.ID {
			mine = &done[i]
		}
	}
	require.NotNil(t, mine, "the tenant that had keys")
	assert.Equal(t, w.tenant.Domain, mine.TenantDomain)
	assert.Equal(t, "true", mine.Details["dek_rotated"])
	assert.Equal(t, strconv.Itoa(keysPerTenant), mine.Details["signing_keys_resealed"])
	assert.Equal(t, model.AuditOutcomeSuccess, mine.Outcome)
	for key, value := range mine.Details {
		assert.False(t, model.IsDeniedAuditKey(key), key)
		assert.NotContains(t, strings.ToLower(value), "key-material", key)
	}
}

func TestRekeyAudit_ATenantWithNothingToChangeIsNotReported(t *testing.T) {
	w, sink := auditedRekeyWorld(t)
	w.apply(port.RekeyOptions{}) // wraps the DEK with the new key
	before := len(sink.ofType(model.RekeyCompletedEvent))

	w.apply(port.RekeyOptions{}) // nothing left to do

	assert.Equal(t, before, len(sink.ofType(model.RekeyCompletedEvent)), "a run that changed nothing completed nothing")
	assert.Empty(t, sink.ofType(model.RekeyFailedEvent))
}

func TestRekeyAudit_ATenantThatFailedIsPublishedAsAWarningWithACodeAndNotTheError(t *testing.T) {
	w, sink := auditedRekeyWorld(t)
	other := w.addTenant("other.example.com")
	_, err := w.oldNode.JWKSForTenant(context.Background(), other.Domain, "https")
	require.NoError(t, err)
	stranger := w.node(rekeyThirdKey, "")
	wrapped, nonce, err := stranger.encryptDEK(make([]byte, 32))
	require.NoError(t, err)
	_, oldNonce := w.storedDEK(other.ID)
	require.NoError(t, w.store.RewrapTenantDEK(context.Background(), other.ID, oldNonce, wrapped, nonce))

	w.apply(port.RekeyOptions{})

	failed := sink.ofType(model.RekeyFailedEvent)
	require.Len(t, failed, 1)
	assert.Equal(t, other.ID, failed[0].TenantID)
	assert.Equal(t, "dek_not_opened_by_any_master_key", failed[0].Reason)
	assert.Equal(t, model.AuditSeverityWarning, failed[0].Severity)
	assert.Equal(t, model.AuditOutcomeFailure, failed[0].Outcome)
	assert.NotContains(t, failed[0].Reason, other.Domain, "the error names the tenant and the step; the code does not")
	assert.NotEmpty(t, sink.ofType(model.RekeyCompletedEvent), "and the tenant that could be done is completed")
}

func TestRekeyAudit_TheFailureCodesAreStable(t *testing.T) {
	tests := map[string]string{
		"x: the data encryption key is opened by neither SPREZZ_MASTER_KEY nor SPREZZ_MASTER_KEY_PREVIOUS: y": "dek_not_opened_by_any_master_key",
		"x: the data encryption key keeps being replaced by another writer: y":                                "dek_contended",
		"x: stage new signing keys: y":          "stage_signing_keys_failed",
		"x: retire the demoted signing keys: y": "retire_demoted_failed",
		"something else":                        "rekey_failed",
	}
	for message, code := range tests {
		assert.Equal(t, code, rekeyFailureReason(errString(message)), message)
	}
	assert.Equal(t, "rekey_failed", rekeyFailureReason(assert.AnError), "an error that is not recognised")
}

type errString string

func (e errString) Error() string { return string(e) }

func TestRekeyAudit_ARekeyerWithoutASinkRunsAsBefore(t *testing.T) {
	w := newRekeyWorld(t)

	report := w.apply(port.RekeyOptions{RotateDEKs: true})

	assert.Zero(t, report.Failed())
	assert.Positive(t, report.Changed())
}
