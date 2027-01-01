package service

import (
	"context"
	"errors"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// The two ways a token can belong to a user that may no longer use it. They are refusals; a failure to read the user is not one.
var (
	errUserGone       = errors.New("the user no longer exists")
	errUserNotAllowed = errors.New("the user is not allowed to sign in")
)

// What introspection and userinfo say about a token whose user may not sign in. Like the causes in oauth_service.go, they are for the
// events; the client is only told that the token is not active.
const (
	causeUserNotFound   inactiveCause = "user_not_found"
	causeUserNotAllowed inactiveCause = "user_not_allowed"
)

// gatedUser loads the user a token or a refresh token belongs to and applies the gate that every other way in has (IsLoginAllowed). It
// is the one rule of the refresh grant, introspection and userinfo, so an access token stops working when the user is blocked,
// deactivated or deleted, and not when it expires. A refusal wraps errUserGone or errUserNotAllowed (and the reason the gate gave). Any
// other error is a failure of the server and is not taken for a refusal, so a fault of the storage does not look like a blocked account.
func (s *OAuthService) gatedUser(ctx context.Context, tenantID uuid.UUID, partitionAlias string, subject uuid.UUID) (*model.UserProfile, error) {
	user, err := s.storage.GetUserProfileByIDAndPartitionAlias(ctx, tenantID, partitionAlias, subject)
	if errors.Is(err, port.ErrUserProfileNotFound) {
		return nil, errUserGone
	}
	if err != nil {
		return nil, fmt.Errorf("oauth_service: could not read the user of the token: %w", err)
	}
	if allowed, gateErr := user.IsLoginAllowed(); !allowed {
		return nil, fmt.Errorf("%w: %w", errUserNotAllowed, gateErr)
	}
	return user, nil
}

// userOfGrant loads and gates the person that a grant issues tokens to, once, before anything is stored or signed: the same gate as
// every other way in (IsLoginAllowed), applied at the moment of issuing and not only when the sign-in happened, because a user can
// be blocked or deleted after. what names the grant's credential for the message ("refresh token"). A refusal is an invalid_grant.
// A failure to read the user is returned as it is and is no refusal, so a fault of the storage does not look like a blocked account.
func (s *OAuthService) userOfGrant(ctx context.Context, tenantID uuid.UUID, partitionAlias, subject, what string) (*model.UserProfile, error) {
	id, err := uuid.Parse(subject)
	if err != nil {
		return nil, fmt.Errorf("%w: the subject of this %s is not a user", port.ErrInvalidGrant, what)
	}
	user, err := s.gatedUser(ctx, tenantID, partitionAlias, id)
	switch {
	case errors.Is(err, errUserGone):
		return nil, fmt.Errorf("%w: the user of this %s no longer exists", port.ErrInvalidGrant, what)
	case errors.Is(err, errUserNotAllowed):
		return nil, fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}
	return user, err
}

// gateTokenUser applies the gate to the user of an access token that is otherwise good. A token that is not a user's (a client
// credentials token has the client as subject, and no partition) has no account to gate. The cause is empty when the token may go on.
func (s *OAuthService) gateTokenUser(ctx context.Context, tenantID uuid.UUID, token *model.IntrospectionResponse) (inactiveCause, error) {
	subject, err := uuid.Parse(token.Subject)
	if err != nil || token.PartitionAlias == "" {
		return causeActive, nil
	}
	_, err = s.gatedUser(ctx, tenantID, token.PartitionAlias, subject)
	switch {
	case errors.Is(err, errUserGone):
		return causeUserNotFound, nil
	case errors.Is(err, errUserNotAllowed):
		return causeUserNotAllowed, nil
	}
	return causeActive, err
}
