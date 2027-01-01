package port

import (
	"context"

	"github.com/google/uuid"
)

type AdminLogonUseCase interface {
	InitiateAdminLogon(ctx context.Context, localTenantID uuid.UUID, flowSessionID uuid.UUID, callbackURI string, targetAdminUI string) (*InitiateFederatedLoginResponse, error)

	// EndAdminSession signs the console user out: it ends the session at the identity provider the console signed in through
	// (when it has one), ends the console session itself, and publishes the sign-off. The provider is asked first because the
	// URL that ends its session is built from the tokens stored under the console session, which are forgotten on every path
	// from there on.
	//
	// It returns the URL to send the browser to (the provider's end_session_endpoint, with the ID token it issued as the hint
	// and the console as the place to come back to), or an empty string when there is nothing to end there: single logout is
	// off, the provider has no end-session endpoint, no token is stored, or the request is the provider's own front-channel
	// call (a frame is never sent on, or it would loop). The URL is returned even when an error is, because the person still
	// has to be sent on: the error says what could not be done, and the caller logs it.
	EndAdminSession(ctx context.Context, cmd AdminLogoutCommand) (string, error)
}

// AdminLogoutCommand names the console session that is being ended.
type AdminLogoutCommand struct {
	TenantID      uuid.UUID
	PartitionID   int64
	SessionID     uuid.UUID
	PostLogoutURI string // where the provider sends the browser back to, normally the console itself
	// UserProfileID is who is signed in, for the record of the sign-off.
	UserProfileID uuid.UUID
	// FrontChannel is set when the identity provider itself makes the request, because its own session ended.
	FrontChannel bool
}
