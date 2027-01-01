package service_test

import (
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// ofType is the events of one type that the publisher was given, in order.
func (e *tenantEvents) ofType(kind model.AuditEventType) []port.AuditEvent {
	var out []port.AuditEvent
	for _, ev := range e.published {
		if ev.Type == kind {
			out = append(out, ev)
		}
	}
	return out
}

// storedOfType is the events of one type that a transaction wrote to the audit store.
func (e *tenantEvents) storedOfType(kind model.AuditEventType) []port.AuditEvent {
	var out []port.AuditEvent
	for _, ev := range e.stored {
		if ev.Type == kind {
			out = append(out, ev)
		}
	}
	return out
}

func mapValuesOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// revokedIDs is the ids of the users whose access was ended, as text.
func revokedIDs(ids []uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}
