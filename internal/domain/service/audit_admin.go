package service

import (
	"context"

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
	return auditTenant(c.tenant, port.AuditEvent{
		Type:     c.kind,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityNotice,
		Actor:    c.actor.AuditActor(),
		Target:   c.target,
		Reason:   c.reason,
		Changes:  c.changes,
		Details:  details,
	})
}

// publishAdminChange publishes a change after it was made. A failure to keep the event does not undo the change: it is counted
// and said by the publisher, and the log has the copy. The changes that must not exist without their event are published in the
// transaction of the change instead (publishAdminChangeIn).
func publishAdminChange(ctx context.Context, sink port.Event, change adminChange) {
	port.PublishAudit(ctx, sink, change.event())
}

// publishAdminChangeIn publishes a change in the transaction of the change, and returns the error of the sink. The caller returns
// it from the function that runs in the transaction, so a change whose event could not be kept is undone: the audit table is then
// a dependency of the action, on purpose. It is for the changes that an attacker with access would want to make without a record.
func publishAdminChangeIn(ctx context.Context, sink port.Event, change adminChange) error {
	if sink == nil {
		return nil
	}
	event := change.event()
	if event.Source == (port.RequestSource{}) {
		event.Source = port.RequestSourceFrom(ctx)
	}
	if event.EventID == uuid.Nil {
		event.EventID = uuid.New()
	}
	return sink.Publish(ctx, event)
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
