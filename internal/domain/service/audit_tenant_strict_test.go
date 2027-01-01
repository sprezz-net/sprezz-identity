package service

import (
	"context"
	"errors"
	"testing"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// auditRefusingStorage is a storage whose transactions cannot keep audit events, like one whose trail is down: what the function of
// a transaction is handed is the storage of the transaction, with an audit store that refuses.
type auditRefusingStorage struct{ *memory.Storage }

func (s auditRefusingStorage) InTransaction(ctx context.Context, fn func(port.Storage) error) error {
	return s.Storage.InTransaction(ctx, func(tx port.Storage) error {
		return fn(downAuditStorage{tx.(*memory.Storage)})
	})
}

// downAuditStorage is the storage of a transaction whose audit store is down. It keeps everything the memory storage does (it is an
// admin storage too) and refuses to append an audit event.
type downAuditStorage struct{ *memory.Storage }

func (s downAuditStorage) AppendAuditEvent(context.Context, port.AuditEvent) error {
	return errTrailDown
}

var errTrailDown = errors.New("the audit trail is down")

// The redirect whitelist decides where a code can be sent: a change of it is recorded with the change or not made.
func TestTenantEvents_ATenantThatCannotKeepTheEventKeepsItsWhitelist(t *testing.T) {
	w := newTenantEventWorld(t)
	before, err := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	require.NoError(t, err)

	w.manage.storage = auditRefusingStorage{w.storage}
	err = w.patch(port.PatchTenantCommand{
		TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionRedirects,
		RedirectWhitelist: []string{"https://evil.example.com/cb"}, DefaultRedirectURI: "https://evil.example.com/cb",
	})

	require.ErrorIs(t, err, errTrailDown)
	after, err := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	require.NoError(t, err)
	assert.Equal(t, before.Config.RedirectWhitelist, after.Config.RedirectWhitelist, "the whitelist is as it was: it cannot be changed while the trail is down")
	assert.Empty(t, w.sink.types())
}

// The same change, with a trail that works, is saved and recorded, and the record says what the whitelist was and is.
func TestTenantEvents_AChangeOfTheWhitelistIsRecordedWithTheOldAndTheNewList(t *testing.T) {
	w := newTenantEventWorld(t)
	old := w.acme.Config.RedirectWhitelist

	require.NoError(t, w.patch(port.PatchTenantCommand{
		TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionRedirects,
		RedirectWhitelist: []string{"https://acme.example.com/cb"}, DefaultRedirectURI: "https://acme.example.com/cb",
	}))

	events := w.trail(t, w.acme.ID, model.TenantUpdatedEvent)
	require.Len(t, events, 1)
	assert.Equal(t, "redirects", events[0].Details["section"])
	require.NotEmpty(t, events[0].Changes)
	assert.Equal(t, "redirect_whitelist", events[0].Changes[0].Attribute)
	assert.Equal(t, old[0], events[0].Changes[0].Old)
}

// A new name and new scopes are recorded after they are saved, and a trail that is down does not stop them.
func TestTenantEvents_ARoutineChangeIsNotRefusedWhenTheEventCannotBeKept(t *testing.T) {
	w := newTenantEventWorld(t)
	w.manage.event = &failingSink{err: errors.New("store is down")}

	err := w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionScopes, PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{}})

	require.NoError(t, err)
	saved, err := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"openid"}, saved.Config.PredefinedScopes)
}

// Switching a tenant off ends its sessions and is recorded as a warning in both trails, in the transaction of the change.
func TestTenantEvents_DeactivatingATenantIsAWarningInBothTrailsAndEndsItsSessions(t *testing.T) {
	w := newTenantEventWorld(t)

	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionStatus, Active: false}))

	own := w.trail(t, w.acme.ID, model.TenantDeactivatedEvent)
	require.Len(t, own, 1)
	assert.Equal(t, model.AuditSeverityWarning, own[0].Severity)
	assert.Equal(t, []model.AttributeChange{{Attribute: "active", Old: "true", New: "false"}}, own[0].Changes)
	assert.Len(t, w.trail(t, w.admin.ID, model.TenantDeactivatedEvent), 1)
	tenant, err := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	require.NoError(t, err)
	assert.False(t, tenant.IsActive)
}

func TestTenantEvents_ASwitchedOffTenantThatIsSwitchedOnIsActivated(t *testing.T) {
	w := newTenantEventWorld(t)
	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionStatus, Active: false}))

	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionStatus, Active: true}))

	assert.Len(t, w.trail(t, w.acme.ID, model.TenantActivatedEvent), 1)
	assert.Len(t, w.trail(t, w.acme.ID, model.TenantDeactivatedEvent), 1, "both are in the trail: what happened, in order")
}

// A tenant is not switched off when the record of it cannot be kept.
func TestTenantEvents_ATenantIsNotSwitchedOffWhenTheTrailIsDown(t *testing.T) {
	w := newTenantEventWorld(t)
	w.manage.storage = auditRefusingStorage{w.storage}

	err := w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionStatus, Active: false})

	require.ErrorIs(t, err, errTrailDown)
	tenant, err := w.storage.ResolveTenantByUUID(context.Background(), w.acme.ID)
	require.NoError(t, err)
	assert.True(t, tenant.IsActive)
}

// A status that is already what is asked for is no change, and no event.
func TestTenantEvents_ASwitchThatChangesNothingIsNotAnEvent(t *testing.T) {
	w := newTenantEventWorld(t)

	require.NoError(t, w.patch(port.PatchTenantCommand{TenantID: w.acme.ID, Actor: w.system, Section: port.TenantSectionStatus, Active: true}))

	assert.Empty(t, w.sink.types())
}
