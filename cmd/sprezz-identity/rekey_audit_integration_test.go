package main

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The command is run by an operator, outside the server, and it is the most sensitive thing that is ever done to the keys.
// What it did has to be in the trail of the tenant afterwards, written by the command itself.
func TestIntegration_RekeyApplyLeavesItsEventsInTheTrailOfTheTenant(t *testing.T) {
	db := newRekeyDB(t)
	ctx := context.Background()

	code, _, stderr := run(t, db.config(newMasterKey, oldMasterKey), "-apply", "-rotate-deks")
	require.Equal(t, exitOK, code, stderr)

	got, err := db.storage.ListAuditEvents(ctx, port.AuditQuery{TenantID: db.tenant})
	require.NoError(t, err)
	types := map[model.AuditEventType]port.AuditEvent{}
	for _, e := range got {
		types[e.Type] = e
	}
	require.Contains(t, types, model.RekeyCompletedEvent, "written to the table before the command exited")
	done := types[model.RekeyCompletedEvent]
	assert.Equal(t, "true", done.Details["dek_rotated"])
	assert.Equal(t, model.AuditActorSystem, done.Actor.Kind)
	assert.Equal(t, "rekey-command", done.Actor.ID)
	assert.Equal(t, rekeyHost, done.TenantDomain)
}

// A dry run changes nothing, so it must not put a record in the trail that says something was done.
func TestIntegration_RekeyDryRunLeavesNothingInTheTrail(t *testing.T) {
	db := newRekeyDB(t)

	code, _, stderr := run(t, db.config(newMasterKey, oldMasterKey), "-rotate-deks")
	require.Equal(t, exitOK, code, stderr)

	got, err := db.storage.ListAuditEvents(context.Background(), port.AuditQuery{TenantID: db.tenant})
	require.NoError(t, err)
	assert.Empty(t, got)
}
