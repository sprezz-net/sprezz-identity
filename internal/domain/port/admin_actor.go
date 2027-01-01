package port

import (
	"errors"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// ErrActorRequired is returned by a use case that changes something when the command says nobody did it. An action with no
// actor cannot be recorded in the audit trail, so it is refused and not recorded as anonymous: the adapter that calls the use
// case has to say who is asking.
var ErrActorRequired = errors.New("the command does not say who is acting")

// AdminActor is who asks a use case of the administration to change something. The adapter fills it in from what it verified
// (the session of the console, or later the token of an API client); the domain never makes one, and trusts it as much as it
// trusts the tenant of the command. The same type serves every adapter, so an event says the same thing whichever way the
// change came in.
type AdminActor struct {
	// Kind is AuditActorUser for a person in the console, and AuditActorClient for a client that acts with a token.
	Kind model.AuditActorKind
	// ID is the user profile of the person, or the client_id of the client.
	ID string
	// TenantID is the tenant the actor belongs to, which is the tenant whose console or API the request was made on. It is not
	// always the tenant that is changed: the system tenant manages the others.
	TenantID uuid.UUID
	// Via is the alias of the identity provider the person signed in through: "admin-sso" for an operator of the platform, who is
	// a profile of the tenant that was provisioned when they signed in, and the alias of a local provider for an administrator of
	// the tenant itself. It tells a reader of the trail one from the other. Empty for a client.
	Via string
}

// Validate refuses an actor that does not say who acts, or that acts as something that cannot act.
func (a AdminActor) Validate() error {
	if a.ID == "" || a.TenantID == uuid.Nil {
		return ErrActorRequired
	}
	if a.Kind != model.AuditActorUser && a.Kind != model.AuditActorClient {
		return ErrActorRequired
	}
	return nil
}

// AuditActor is the actor as an audit event records it.
func (a AdminActor) AuditActor() AuditActor {
	return AuditActor{Kind: a.Kind, ID: a.ID}
}

// IsUser reports whether the actor is the user with the given profile ID. It is what the rule "you cannot do this to your own
// account" compares, and it is false for a client, which has no account of its own to protect.
func (a AdminActor) IsUser(profileID uuid.UUID) bool {
	return a.Kind == model.AuditActorUser && a.ID == profileID.String()
}

// UserActor is the actor of a person who is signed in to the console of a tenant.
func UserActor(tenantID, profileID uuid.UUID, via string) AdminActor {
	return AdminActor{Kind: model.AuditActorUser, ID: profileID.String(), TenantID: tenantID, Via: via}
}

// ClientActor is the actor of a client that acts with a token.
func ClientActor(tenantID uuid.UUID, clientID string) AdminActor {
	return AdminActor{Kind: model.AuditActorClient, ID: clientID, TenantID: tenantID}
}
