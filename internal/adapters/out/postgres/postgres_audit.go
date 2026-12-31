package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	sqlcdb "sprezz-identity/internal/adapters/out/postgres/db"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/jackc/pgx/v5/pgtype"
)

const (
	defaultAuditPage = 100
	maxAuditPage     = 500
)

var _ port.AuditStore = (*PostgresStorage)(nil)

// auditPayload is what of an event is kept in the JSONB column: what the typed columns do not hold.
type auditPayload struct {
	Changes []model.AttributeChange `json:"changes,omitempty"`
	Details map[string]string       `json:"details,omitempty"`
}

// AppendAuditEvent adds one event to the trail. It runs in the transaction of the caller when there is one, so an
// event about a change is committed with the change or not at all.
func (s *PostgresStorage) AppendAuditEvent(ctx context.Context, event port.AuditEvent) error {
	payload, err := json.Marshal(auditPayload{Changes: event.Changes, Details: event.Details})
	if err != nil {
		return fmt.Errorf("storage: failed to encode the audit event: %w", err)
	}
	err = s.queries.InsertAuditEvent(ctx, sqlcdb.InsertAuditEventParams{
		EventID:        toPGUUID(event.EventID),
		TenantUuid:     toPGUUID(event.TenantID),
		TenantDomain:   event.TenantDomain,
		SchemaVersion:  model.AuditSchemaVersion,
		EventType:      string(event.Type),
		RetentionClass: string(event.Type.RetentionClass()),
		Outcome:        string(event.Outcome),
		Severity:       string(event.Severity),
		ActorKind:      string(event.Actor.Kind),
		Subject:        event.Actor.ID,
		TargetKind:     event.Target.Kind,
		TargetID:       event.Target.ID,
		ClientID:       event.ClientID,
		Ip:             event.Source.IP,
		UserAgent:      event.Source.UserAgent,
		RequestID:      event.Source.RequestID,
		Aal:            int16(event.AAL),
		Ial:            int16(event.IAL),
		Acr:            event.ACR,
		Reason:         event.Reason,
		Payload:        payload,
		OccurredAt:     pgtype.Timestamptz{Time: event.OccurredAt, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("storage: failed to append the audit event: %w", err)
	}
	return nil
}

// ListAuditEvents reads the events of one tenant, newest first.
func (s *PostgresStorage) ListAuditEvents(ctx context.Context, query port.AuditQuery) ([]port.AuditEvent, error) {
	limit := query.Limit
	if limit <= 0 {
		limit = defaultAuditPage
	}
	limit = min(limit, maxAuditPage)
	before := query.Before
	if before.IsZero() {
		before = time.Now().UTC().Add(time.Minute)
	}
	rows, err := s.queries.ListAuditEvents(ctx, sqlcdb.ListAuditEventsParams{
		TenantUuid: toPGUUID(query.TenantID),
		EventType:  string(query.Type),
		Outcome:    string(query.Outcome),
		Before:     pgtype.Timestamptz{Time: before, Valid: true},
		RowLimit:   int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("storage: failed to read the audit events: %w", err)
	}
	events := make([]port.AuditEvent, 0, len(rows))
	for _, row := range rows {
		event, err := auditEventFromRow(row)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, nil
}

func auditEventFromRow(row sqlcdb.ListAuditEventsRow) (port.AuditEvent, error) {
	var payload auditPayload
	if len(row.Payload) > 0 {
		if err := json.Unmarshal(row.Payload, &payload); err != nil {
			return port.AuditEvent{}, fmt.Errorf("storage: failed to decode the audit event: %w", err)
		}
	}
	id, err := pgUUIDToUUID(row.EventID)
	if err != nil {
		return port.AuditEvent{}, err
	}
	tenantID, err := pgUUIDToUUID(row.TenantUuid)
	if err != nil {
		return port.AuditEvent{}, err
	}
	return port.AuditEvent{
		EventID:      id,
		TenantID:     tenantID,
		TenantDomain: row.TenantDomain,
		Type:         model.AuditEventType(row.EventType),
		OccurredAt:   row.OccurredAt.Time,
		Outcome:      model.AuditOutcome(row.Outcome),
		Severity:     model.AuditSeverity(row.Severity),
		Actor:        port.AuditActor{Kind: model.AuditActorKind(row.ActorKind), ID: row.Subject},
		Target:       port.AuditTarget{Kind: row.TargetKind, ID: row.TargetID},
		ClientID:     row.ClientID,
		Source:       port.RequestSource{IP: row.Ip, UserAgent: row.UserAgent, RequestID: row.RequestID},
		AAL:          int(row.Aal),
		IAL:          int(row.Ial),
		ACR:          row.Acr,
		Reason:       row.Reason,
		Changes:      payload.Changes,
		Details:      payload.Details,
	}, nil
}
