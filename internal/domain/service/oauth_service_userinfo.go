package service

import (
	"context"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// ProcessUserInfoRequest completely orchestrates specification-driven OIDC UserInfo evaluations,
// verifying token activity, performing sender-constrained DPoP proofs, and filtering claims down to authorized scopes.
func (s *OAuthService) ProcessUserInfoRequest(ctx context.Context, cmd port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
	if cmd.AuthorizationHeader == "" {
		return nil, fmt.Errorf("%w: missing authorization header credentials", port.ErrInvalidGrant)
	}

	var tokenStr string
	var isDPoPHeaderProvided bool

	switch {
	case strings.HasPrefix(cmd.AuthorizationHeader, "Bearer "):
		tokenStr = strings.TrimPrefix(cmd.AuthorizationHeader, "Bearer ")
	case strings.HasPrefix(cmd.AuthorizationHeader, "DPoP "):
		tokenStr = strings.TrimPrefix(cmd.AuthorizationHeader, "DPoP ")
		isDPoPHeaderProvided = true
	default:
		return nil, fmt.Errorf("%w: unsupported token authorization scheme", port.ErrInvalidGrant)
	}

	if tokenStr == "" {
		return nil, fmt.Errorf("%w: empty token payload context", port.ErrInvalidGrant)
	}

	// 1. Evaluate token activity state and real-time blacklists
	introspection, err := s.IntrospectToken(ctx, cmd.TenantID, "", tokenStr)
	if err != nil || !introspection.Active {
		return nil, fmt.Errorf("%w: target authorization token is inactive or revoked", port.ErrInvalidGrant)
	}

	// 2. Sender-constrained tokens (RFC 9449): a token bound to a key is honoured only with a proof of that key
	if err := s.checkDPoPAtResource(ctx, cmd, introspection, tokenStr, isDPoPHeaderProvided); err != nil {
		return nil, err
	}

	// 3. Resolve user identity profile from isolated multi-tenant partition bounds
	parsedSubjectUUID, err := uuid.Parse(introspection.Subject)
	if err != nil {
		return nil, fmt.Errorf("%w: token subject field is malformed", port.ErrInvalidGrant)
	}

	userProfile, err := s.storage.GetUserProfileByIDAndPartitionAlias(ctx, cmd.TenantID, introspection.PartitionAlias, parsedSubjectUUID)
	if err != nil {
		return nil, fmt.Errorf("%w: target user record missing from context partition", port.ErrInvalidGrant)
	}

	// 4. Populate and filter claims dynamically using the model's pure Go logic
	grantedScopes := strings.Split(introspection.Scope, " ")

	userInfoClaims := model.OIDCTokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			Subject: userProfile.ID.String(),
		},
	}

	hasScope := func(target string) bool {
		for _, sc := range grantedScopes {
			if sc == target {
				return true
			}
		}
		return false
	}

	if hasScope("profile") {
		userInfoClaims.Name = userProfile.DisplayName()
		userInfoClaims.GivenName = userProfile.FirstName
		userInfoClaims.FamilyName = userProfile.LastName
		userInfoClaims.PreferredUsername = userProfile.PreferredUsername
	}
	if hasScope("email") {
		userInfoClaims.Email = userProfile.Email
		userInfoClaims.EmailVerified = userProfile.EmailVerified
	}

	return &userInfoClaims, nil
}
