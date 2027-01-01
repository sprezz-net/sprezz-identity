package port

import (
	"context"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// AuditActor is who did what an event records.
type AuditActor struct {
	Kind model.AuditActorKind
	// ID is the identifier of the actor: the subject of a person, the client_id of a client. For a failed sign-on it is
	// empty or a keyed digest of what was typed, never the typed name.
	ID string
}

// AuditTarget is what the event was done to, when that is not the actor.
type AuditTarget struct {
	Kind string
	ID   string
}

// RequestSource is where a request came from. The HTTP adapter puts it on the context, so the services that publish
// events need not know about HTTP.
type RequestSource struct {
	// IP is the address of the client as far as the server can tell (trusted proxies are taken into account).
	IP        string
	UserAgent string
	RequestID string
}

// AuditEvent is one fact worth investigating later. It is append-only: once published it is never changed.
//
// What an event must never hold: passwords, hashes, secrets, whole tokens (access, refresh, ID, codes, DPoP proofs),
// keys, cookies, the Authorization header or the query of a redirect. Changes and Details are cleaned by Sanitized
// before an event is stored or logged, but the publisher is responsible for not putting them there.
type AuditEvent struct {
	EventID  uuid.UUID
	TenantID uuid.UUID
	// TenantDomain is kept next to the id, so the row still says what tenant it was about after the tenant is deleted.
	TenantDomain string
	Type         model.AuditEventType
	// OccurredAt is set by the publisher adapter when it is zero.
	OccurredAt time.Time
	Outcome    model.AuditOutcome
	Severity   model.AuditSeverity
	Actor      AuditActor
	Target     AuditTarget
	ClientID   string
	Source     RequestSource
	// AAL, IAL and ACR are the assurance of the session behind the event, when there is one.
	AAL    int
	IAL    int
	ACR    string
	Reason string
	// Changes lists the attributes that changed, with the old and new value.
	Changes []model.AttributeChange
	// Details holds what is specific to the event type, for example the name of a limit or the kid of a key.
	Details map[string]string
	// Persisted is set by a use case that wrote the event itself, in the transaction of the change it is about, so that the event and
	// the change stand or fall together. The publisher that keeps events skips such an event, and the others (the log) publish it as
	// usual: it is given to them after the transaction committed, with the same id and time it was stored with.
	Persisted bool
}

// Sanitized returns the event as it may be stored and logged: texts cut and cleaned, detail keys that name a credential
// dropped, and the values of sensitive attributes removed. The receiver is not changed.
func (e AuditEvent) Sanitized() AuditEvent {
	e.TenantDomain = model.SanitizeAuditText(e.TenantDomain)
	e.ClientID = model.SanitizeAuditText(e.ClientID)
	e.ACR = model.SanitizeAuditText(e.ACR)
	e.Reason = model.SanitizeAuditText(e.Reason)
	e.Actor.ID = model.SanitizeAuditText(e.Actor.ID)
	e.Target = AuditTarget{Kind: model.SanitizeAuditText(e.Target.Kind), ID: model.SanitizeAuditText(e.Target.ID)}
	e.Source = RequestSource{
		IP:        model.SanitizeAuditText(e.Source.IP),
		UserAgent: model.SanitizeAuditText(e.Source.UserAgent),
		RequestID: model.SanitizeAuditText(e.Source.RequestID),
	}
	e.Details = model.SanitizeAuditDetails(e.Details)
	changes := make([]model.AttributeChange, 0, len(e.Changes))
	for _, c := range e.Changes {
		if len(changes) >= model.MaxAuditChanges {
			break
		}
		changes = append(changes, c.Sanitized())
	}
	e.Changes = changes
	return e
}

// Event is where events are published. An implementation keeps them (the database, the log) and decides for itself how
// a failure to keep one is handled: for an event of a noisy type it must not slow the caller down.
type Event interface {
	Publish(ctx context.Context, event AuditEvent) error
}

type requestSourceKey struct{}

// WithRequestSource returns a context that carries where the request came from.
func WithRequestSource(ctx context.Context, source RequestSource) context.Context {
	return context.WithValue(ctx, requestSourceKey{}, source)
}

// RequestSourceFrom is where the request of the context came from; empty when the context carries nothing.
func RequestSourceFrom(ctx context.Context) RequestSource {
	source, _ := ctx.Value(requestSourceKey{}).(RequestSource)
	return source
}

// PublishAudit publishes an event, filling in what the context knows (the source of the request) and the id. It does
// nothing when there is no Event, so a service built without one (as in many tests) still works. A failure is never
// returned: the action that was audited has happened, and the publisher has reported the failure itself.
func PublishAudit(ctx context.Context, sink Event, event AuditEvent) {
	if sink == nil {
		return
	}
	if event.Source == (RequestSource{}) {
		event.Source = RequestSourceFrom(ctx)
	}
	if event.EventID == uuid.Nil {
		event.EventID = uuid.New()
	}
	_ = sink.Publish(ctx, event)
}
