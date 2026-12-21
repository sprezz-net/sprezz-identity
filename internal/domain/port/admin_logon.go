package port

import (
	"context"

	"github.com/google/uuid"
)

type AdminLogonUseCase interface {
	InitiateAdminLogon(ctx context.Context, localTenantID uuid.UUID, flowSessionID uuid.UUID, callbackURI string, targetAdminUI string) (*InitiateFederatedLoginResponse, error)

	// InitiateAdminLogout ends what the console's own sign-out cannot reach: the session at the identity provider the
	// console signed in through. It returns the URL to send the browser to (the provider's end_session_endpoint, with
	// the ID token it issued as the hint and the console as the place to come back to), or an empty string when there
	// is nothing to end there: single logout is off, the provider has no end-session endpoint, or no token is stored.
	// It also forgets the stored upstream tokens of the session. Call it before the session itself is revoked.
	InitiateAdminLogout(ctx context.Context, cmd AdminLogoutCommand) (string, error)
}

// AdminLogoutCommand names the console session that is being ended.
type AdminLogoutCommand struct {
	TenantID      uuid.UUID
	PartitionID   int64
	SessionID     uuid.UUID
	PostLogoutURI string // where the provider sends the browser back to, normally the console itself
}
