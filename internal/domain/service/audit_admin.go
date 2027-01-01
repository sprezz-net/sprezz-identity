package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// adminChange is what an administration use case says about a change it made: which event, in whose trail, who did it, what it
// was done to and what attributes changed. The events of the console and of any other adapter are built from it in one place,
// so that they say the same things and none of them can forget the actor.
type adminChange struct {
	kind   model.AuditEventType
	tenant *model.Tenant // the trail the event is published in; the tenant that was changed
	actor  port.AdminActor
	target port.AuditTarget
	// changes are the attributes that changed, with their old and new values. The values of a sensitive attribute (a password, a
	// secret) are dropped when the event is sanitized, and it is better still never to hand them over.
	changes []model.AttributeChange
	// details is what is specific to the event. It never holds a credential.
	details map[string]string
	reason  string
	// severity defaults to notice. A change that ends access for people (a tenant switched off) or removes what cannot come back is a
	// warning.
	severity model.AuditSeverity
}

// event builds the audit event of the change.
func (c adminChange) event() port.AuditEvent {
	details := make(map[string]string, len(c.details)+2)
	for k, v := range c.details {
		details[k] = v
	}
	if c.actor.Via != "" {
		details["via"] = c.actor.Via
	}
	if c.tenant != nil && c.actor.TenantID != c.tenant.ID {
		// The actor belongs to another tenant: the platform changing a tenant, and not the tenant's own administrator.
		details["actor_tenant"] = c.actor.TenantID.String()
	}
	severity := c.severity
	if severity == "" {
		severity = model.AuditSeverityNotice
	}
	return auditTenant(c.tenant, port.AuditEvent{
		Type:     c.kind,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: severity,
		Actor:    c.actor.AuditActor(),
		Target:   c.target,
		Reason:   c.reason,
		Changes:  c.changes,
		Details:  details,
	})
}

// publishAdminChange publishes a change after it was made. A failure to keep the event does not undo the change: it is counted
// and said by the publisher, and the log has the copy. The changes that must not exist without their event are written in the
// transaction of the change instead (appendAdminChange), and logged after it commits (logAdminChange).
func publishAdminChange(ctx context.Context, sink port.Event, change adminChange) {
	port.PublishAudit(ctx, sink, change.event())
}

// appendAdminChange writes the event of a change in the transaction of the change, and returns the event as it was stored. txRepo is
// the storage that port.Storage.InTransaction handed to the function of the transaction: it is the one whose writes are part of it.
// The caller returns the error from that function, so a change whose event could not be kept is undone, and an event about a
// change that was rolled back is not left behind. The audit table is then a dependency of the action, on purpose: it is for the
// changes that an attacker with access would want to make without a record.
//
// The event goes straight to the store and not through the publisher of the process. The publisher holds the storage outside the
// transaction, so what it writes is on another connection and stays when the change is rolled back. The caller gives the returned
// event to the publisher after the transaction committed (logAdminChange), marked as already stored, so that the log has it too.
func appendAdminChange(ctx context.Context, txRepo port.Storage, change adminChange) (port.AuditEvent, error) {
	store, ok := txRepo.(port.AuditStore)
	if !ok {
		return port.AuditEvent{}, errAuditStoreUnavailable
	}
	event := change.event()
	event.OccurredAt = time.Now().UTC()
	if event.Source == (port.RequestSource{}) {
		event.Source = port.RequestSourceFrom(ctx)
	}
	event.EventID = uuid.New()
	event = event.Sanitized()
	if err := store.AppendAuditEvent(ctx, event); err != nil {
		return port.AuditEvent{}, fmt.Errorf("the change was undone because its audit event could not be kept: %w", err)
	}
	event.Persisted = true
	return event, nil
}

// errAuditStoreUnavailable is returned when the storage of a transaction cannot keep audit events. A change that must be recorded
// is refused then, and not made without a record.
var errAuditStoreUnavailable = errors.New("the storage of the transaction cannot keep audit events")

// logAdminChange gives the events that were written in a transaction to the publisher, after the transaction committed. They are
// marked as stored, so only the log writes them.
func logAdminChange(ctx context.Context, sink port.Event, events ...port.AuditEvent) {
	for _, event := range events {
		port.PublishAudit(ctx, sink, event)
	}
}

// attributeChange is one changed attribute as a change list entry. An attribute that did not change is left out by the caller.
func attributeChange(name, old, new string) model.AttributeChange {
	return model.AttributeChange{Attribute: name, Old: old, New: new}
}

// changedAttributes compares two values of the attributes named, and lists the ones that differ. The names are the ones an
// administrator sees, so that a reader of the trail does not need the code to read it.
func changedAttributes(pairs ...[3]string) []model.AttributeChange {
	var out []model.AttributeChange
	for _, p := range pairs {
		if p[1] != p[2] {
			out = append(out, attributeChange(p[0], p[1], p[2]))
		}
	}
	return out
}
