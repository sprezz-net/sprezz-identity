package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// mintTarget is the application a set of tokens is minted for: the three rows that say how it may be used.
type mintTarget struct {
	app     *model.Application
	profile *model.ApplicationProfile
	group   *model.ApplicationGroup
}

// mintTokensFromSession converts an authorized authentication context into a signed stateless JWT pair [5.7].
func (s *OAuthService) mintTokensFromSession(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand) (*model.TokenSetResponse, error) {
	// A grant for a person reads and gates the user before it gets here. One that did not is a mistake of the code, and it is
	// refused, because the alternative is a token for somebody who was never looked at.
	if !cmd.IsMachineToMachine && cmd.User == nil {
		return nil, errors.New("oauth_service: tokens for a person were asked for without the person")
	}

	target, err := s.resolveMintTarget(ctx, tenant, cmd)
	if err != nil {
		return nil, err
	}

	now := s.clock.Now()
	audiences := audiencesFor(cmd, target.group)

	if cmd.IsMachineToMachine {
		// No human actor is involved
		cmd.ACR = ""
		cmd.AMR = nil
		cmd.PartitionAlias = ""
	}

	accessToken, accessTokenID, err := s.signAccessToken(ctx, tenant, cmd, target.profile, audiences, now)
	if err != nil {
		return nil, err
	}

	issued := issuedTokens{
		grant: cmd.Grant, clientID: cmd.ClientID, subject: cmd.Subject, machine: cmd.IsMachineToMachine, scopes: cmd.Scopes,
		audiences: audiences, jti: accessTokenID, sessionID: cmd.SessionID, bound: cmd.Confirmation != nil,
		expiresIn: int64(target.profile.AccessTokenLifetime.Seconds()), extra: cmd.AuditExtra,
	}
	response := &model.TokenSetResponse{
		AccessToken: accessToken,
		TokenType:   tokenSchemeOf(cmd.Confirmation),
		ExpiresIn:   issued.expiresIn,
	}

	if !cmd.IsMachineToMachine {
		if err := s.addUserTokens(ctx, tenant, cmd, target.profile, audiences, now, response, &issued); err != nil {
			return nil, err
		}
	}

	s.auditTokensIssued(ctx, tenant, issued)
	return response, nil
}

// addUserTokens adds what only a token for a person has: the ID token when openid was asked for, and the refresh token. It
// records on issued what it made, for the event.
func (s *OAuthService) addUserTokens(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand, profile *model.ApplicationProfile, audiences []string, now time.Time, response *model.TokenSetResponse, issued *issuedTokens) error {
	idToken, err := s.signIDToken(ctx, tenant, cmd, profile, now)
	if err != nil {
		return err
	}
	response.IDToken = idToken
	issued.idToken = idToken != ""

	refreshTokenID, family, err := s.issueRefreshToken(ctx, tenant, cmd, audiences, now.Add(profile.RefreshTokenLifetime), now)
	if err != nil {
		return err
	}
	response.RefreshToken = refreshTokenID
	issued.refresh = refreshTokenID != ""
	issued.family = tokenFamilyOf(refreshTokenID, cmd.ExistingTokenFamilyID, family)
	return nil
}

// resolveMintTarget finds the application the tokens are for, from the command or from the storage, and refuses one that an
// administrator has switched off, at any of its three levels.
func (s *OAuthService) resolveMintTarget(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand) (*mintTarget, error) {
	target := &mintTarget{app: cmd.Application, profile: cmd.ApplicationProfile, group: cmd.ApplicationGroup}

	if target.app == nil || target.profile == nil || target.group == nil {
		app, profile, group, err := s.storage.GetApplicationByClientID(ctx, tenant.ID, cmd.ClientID)
		if err != nil {
			return nil, fmt.Errorf("oauth_service: target client application unresolvable: %w", err)
		}
		target = &mintTarget{app: app, profile: profile, group: group}
	}

	// Ironclad Safety Gate: Deny token rotation if any single entity node is administratively suspended [5.7]
	if target.app == nil || !target.app.IsEnabled {
		return nil, fmt.Errorf("%w: %w: target application is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}
	if target.group == nil || !target.group.IsEnabled {
		return nil, fmt.Errorf("%w: %w: target application group is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}
	if target.profile == nil || !target.profile.IsEnabled {
		return nil, fmt.Errorf("%w: %w: target application profile is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}
	return target, nil
}

// audiencesFor compiles the audiences of the tokens if the command does not say them [5.7]: the client first, then the audiences
// of its group.
func audiencesFor(cmd mintTokensCommand, group *model.ApplicationGroup) []string {
	if len(cmd.OverrideAudiences) > 0 {
		return cmd.OverrideAudiences
	}
	audiences := []string{cmd.ClientID}
	for _, aud := range group.AllowedAudiences {
		if aud != cmd.ClientID {
			audiences = append(audiences, aud)
		}
	}
	return audiences
}
