package memory

import (
	"context"
	"sort"

	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

var _ port.AuditStore = (*Storage)(nil)

// AppendAuditEvent adds an event to the trail. Like every other write of the store it is part of the transaction it is called in:
// an event written in a transaction that is rolled back is not left behind. An event with an id that is already there is the same
// event and is not added twice.
func (s *Storage) AppendAuditEvent(_ context.Context, event port.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if event.EventID == uuid.Nil {
		event.EventID = uuid.New()
	}
	if _, exists := s.auditEvents[event.EventID]; exists {
		return nil
	}
	s.auditEvents[event.EventID] = cloneAuditEvent(event)
	return nil
}

// ListAuditEvents reads the events of one tenant, newest first, as the database does.
func (s *Storage) ListAuditEvents(_ context.Context, query port.AuditQuery) ([]port.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []port.AuditEvent
	for _, e := range s.auditEvents {
		if e.TenantID != query.TenantID {
			continue
		}
		if query.Type != "" && e.Type != query.Type {
			continue
		}
		if query.Outcome != "" && e.Outcome != query.Outcome {
			continue
		}
		if !query.Before.IsZero() && !e.OccurredAt.Before(query.Before) {
			continue
		}
		out = append(out, cloneAuditEvent(e))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OccurredAt.After(out[j].OccurredAt) })
	limit := query.Limit
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// cloneAuditEvent copies the parts of an event that a write through the copy could reach.
func cloneAuditEvent(e port.AuditEvent) port.AuditEvent {
	if e.Details != nil {
		details := make(map[string]string, len(e.Details))
		for k, v := range e.Details {
			details[k] = v
		}
		e.Details = details
	}
	e.Changes = append(e.Changes[:0:0], e.Changes...)
	return e
}
