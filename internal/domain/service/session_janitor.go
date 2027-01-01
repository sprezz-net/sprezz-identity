package service

import (
	"context"
	"fmt"
	"strconv"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// SessionJanitor ends the browser sessions that are past their deadline and says, for the audit trail, how many ended. A session
// that ends by time is nobody's action, so what is published is a count: one SessionExpiredEvent for each tenant and each way a
// session ended, and never one for each session. Without it sessions would go silently: the query that looks a session up
// already ignores one that is past its deadline, and the removal of the row is housekeeping.
//
// The event is made when the sweep runs, so it is dated then and not at the moment each session expired. It says so
// (details.swept_at): the trail is honest about what it knows, which is that the sessions had ended by then.
type SessionJanitor struct {
	storage port.Storage
	clock   port.Clock
	event   port.Event
}

// NewSessionJanitor builds the janitor. It publishes nothing until it is given an event sink.
func NewSessionJanitor(s port.Storage, c port.Clock) *SessionJanitor {
	return &SessionJanitor{storage: s, clock: c}
}

// WithEvent gives the janitor the place where what it counted is published. Without one nothing is.
func (j *SessionJanitor) WithEvent(e port.Event) *SessionJanitor {
	j.event = e
	return j
}

// Sweep removes the sessions past their deadline and publishes what ended. A failure of the storage is returned and nothing is
// published: no session was counted that was not removed. Several nodes may sweep at once; each session is removed, and so
// counted, by exactly one of them, so a tenant may get more than one event for a sweep and a reader adds them up.
func (j *SessionJanitor) Sweep(ctx context.Context) error {
	ended, err := j.storage.SweepExpiredSSOSessions(ctx)
	if err != nil {
		return fmt.Errorf("session_janitor: could not sweep the expired sessions: %w", err)
	}
	now := j.clock.Now()
	for _, group := range ended {
		if group.Count <= 0 {
			continue
		}
		port.PublishAudit(ctx, j.event, port.AuditEvent{
			TenantID:     group.TenantID,
			TenantDomain: group.TenantDomain,
			Type:         model.SessionExpiredEvent,
			Outcome:      model.AuditOutcomeSuccess,
			Severity:     model.AuditSeverityInfo,
			Actor:        port.AuditActor{Kind: model.AuditActorSystem, ID: "session-janitor"},
			Reason:       group.Reason,
			Details: map[string]string{
				"count":    strconv.FormatInt(group.Count, 10),
				"swept_at": now.UTC().Format("2006-01-02T15:04:05Z07:00"),
			},
		})
	}
	return nil
}
