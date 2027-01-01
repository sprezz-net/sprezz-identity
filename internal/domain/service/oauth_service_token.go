package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// tokenFamilyOf is the family of the refresh token that was issued, or empty when none was: the family that the request
// brought (a rotation), or the one that was made for it.
func tokenFamilyOf(refreshTokenID, existing, issued string) string {
	if refreshTokenID == "" {
		return ""
	}
	if existing != "" {
		return existing
	}
	return issued
}

// ExchangeCodeForTokens executes Use Case 3.1: Authorization Code Exchange with PKCE validation & PID injection
func (s *OAuthService) exchangeCodeForTokens(
	ctx context.Context,
	cmd port.ExchangeCodeForTokensCommand,
) (*model.TokenSetResponse, error) {
	// A deactivated tenant issues nothing, and the check runs before the code is consumed so nothing changes.
	tenantOfRequest, err := activeTenantFor(ctx, s.storage, cmd.Tenant, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}

	// A proof that is wrong is refused before the code is consumed, so the client can try again with a right one.
	confirmation, err := s.confirmationFromProof(ctx, tenantOfRequest, cmd.DPoPProof)
	if err != nil {
		return nil, err
	}

	now := s.clock.Now()

	// 1. Destructive Read: Atomically fetch and consume the authorization session to prevent replay vectors
	authSession, err := s.storage.GetAndConsumeAuthSession(ctx, cmd.TenantID, cmd.Code)
	if err != nil {
		return nil, fmt.Errorf("%w: code is invalid, used, or mismatched: %w", port.ErrInvalidGrant, err)
	}

	// 2. Temporal Guardrail: Assert code validity window (standard maximum 5-minute ceiling)
	if now.After(authSession.ExpiresAt) {
		return nil, fmt.Errorf("%w: authorization code has expired", port.ErrInvalidGrant)
	}

	// 3. Structural Boundary Verification: Validate client matching context rules
	if authSession.ClientID != cmd.ClientID {
		return nil, fmt.Errorf("%w: client identity context mismatch", port.ErrInvalidGrant)
	}

	// 4. Cryptographic Validation Layer: Enforce High-Entropy PKCE S256 Verifier verification
	if err := s.checkPKCEVerifier(ctx, cmd, authSession); err != nil {
		return nil, err
	}

	// 5. Dual-Track Namespace Translation: Resolve raw database PartitionID to stateless wire-level Alias
	partition, err := s.storage.GetPartitionByID(ctx, cmd.TenantID, authSession.PartitionID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: internal partition context unresolved: %w", err)
	}

	tenant, err := activeTenantFor(ctx, s.storage, cmd.Tenant, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: multi-tenant structural boundaries unavailable: %w", err)
	}

	// 6. Session to client tracking [Section 7.2]
	// Dynamically register that this client application is actively participating inside this SSO session loop
	if authSession.SessionID != "" {
		if err := s.storage.RecordClientSessionLink(ctx, cmd.TenantID, authSession.SessionID, cmd.ClientID, now); err != nil {
			return nil, fmt.Errorf("oauth_service: failed to log client session association: %w", err)
		}
	}

	// 7. The login is not counted here. A sign-in is counted once, when its session exists (SSOSessionService.PromoteSession); a
	// code exchange is a client redeeming what that sign-in produced, and a session with several clients has several exchanges.
	// Counting them made the login count of a user a number of token exchanges.

	// 8. Invoke our consolidated token emission routine using the type-safe command structure [1.14]
	// Sourced flatly out of your temporary database storage row object, carrying forward both ACR and AMR footprints.
	return s.mintTokensFromSession(ctx, tenant, mintTokensCommand{
		PartitionAlias:        partition.AliasName,
		ClientID:              cmd.ClientID,
		Subject:               authSession.Subject,
		SessionID:             authSession.SessionID,
		Scopes:                authSession.Scopes,
		IdentityProviderID:    authSession.IdentityProviderID,
		IdentityProviderAlias: authSession.IdentityProviderAlias,
		ACR:                   authSession.ACRValues, // Pre-calculated system string injected natively
		AMR:                   authSession.AMRValues, // Verified authenticators list array injected natively
		Confirmation:          confirmation,          // The key of the DPoP proof, when the client sent one
		ExistingTokenFamilyID: "",                    // Triggers fresh tree lineage family generation
		OverrideAudiences:     nil,                   // Triggers database application group compilation [5.7]
		Application:           cmd.Application,
		ApplicationProfile:    cmd.ApplicationProfile,
		ApplicationGroup:      cmd.ApplicationGroup,
		Grant:                 model.GrantTypeAuthorizationCode,
	})
}

// RotateRefreshToken executes Use Case 3.2: single-use refresh token rotation [5.7].
//
// A refresh token is an opaque random string that names a row in storage, and that row holds everything the next tokens
// are built from. The request brings nothing else: not the old access token (it has usually expired, that is why the
// client refreshes) and no cookie. Presenting a token that was used already means two parties hold it, so the whole
// family is revoked and the browser session it came from is ended.
func (s *OAuthService) rotateRefreshToken(
	ctx context.Context,
	cmd port.RotateRefreshTokenCommand,
) (*model.TokenSetResponse, error) {
	// A deactivated tenant rotates nothing; the token stays unused and the family intact.
	tenant, err := activeTenantFor(ctx, s.storage, cmd.Tenant, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}

	tokenRecord, err := s.storage.GetRefreshToken(ctx, cmd.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("%w: refresh token is unrecognized or invalid: %w", port.ErrInvalidGrant, err)
	}
	if err := s.checkRefreshTokenBinding(tokenRecord, cmd); err != nil {
		return nil, err
	}

	// Presenting a used token is the signal of a stolen one: end the family and the session behind it.
	if tokenRecord.IsUsed {
		return nil, s.revokeCompromisedFamily(ctx, tenant, tokenRecord, "token_already_used")
	}
	if err := s.refuseUnusableClient(cmd); err != nil {
		return nil, err
	}

	// A user that may not sign in may not refresh either: a blocked, deactivated or deleted account gets no new tokens, whatever
	// its refresh token still says. The check precedes the use of the token, so a refused request leaves the token as it was.
	if err := s.refuseUnusableUser(ctx, tenant, tokenRecord); err != nil {
		return nil, err
	}

	// A token bound to a key is refreshed only with a proof of that key, and the check precedes the use of the token: a
	// request with the wrong key leaves the token as it was.
	confirmation, err := s.refreshConfirmation(ctx, tenant, cmd.DPoPProof, tokenRecord.ConfirmationJKT)
	if err != nil {
		return nil, err
	}

	// Of two requests with the same token at the same moment exactly one gets to use it; the other is a replay.
	claimed, err := s.storage.MarkRefreshTokenUsed(ctx, cmd.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: token status invalidation pass failed: %w", err)
	}
	if !claimed {
		return nil, s.revokeCompromisedFamily(ctx, tenant, tokenRecord, "concurrent_use")
	}

	// The child tokens carry what the first ones did, read from the record: the audiences the user authorised stay, even
	// when the group has changed since.
	return s.mintTokensFromSession(ctx, tenant, mintTokensCommand{
		PartitionAlias:        tokenRecord.PartitionAlias,
		ClientID:              cmd.ClientID,
		Subject:               tokenRecord.Subject,
		SessionID:             tokenRecord.SessionID,
		Scopes:                tokenRecord.Scopes,
		IdentityProviderID:    tokenRecord.IdentityProviderID,
		IdentityProviderAlias: tokenRecord.IdentityProviderAlias,
		ACR:                   tokenRecord.ACR,
		AMR:                   tokenRecord.AMR,
		Confirmation:          confirmation,
		ExistingTokenFamilyID: tokenRecord.TokenFamilyID, // the lineage the breach detection follows
		OverrideAudiences:     tokenRecord.Audiences,
		Application:           cmd.Application,
		ApplicationProfile:    cmd.ApplicationProfile,
		ApplicationGroup:      cmd.ApplicationGroup,
		Grant:                 model.GrantTypeRefreshToken,
	})
}

// checkRefreshTokenBinding refuses a token that belongs to another tenant or client, that has expired, or that was stored
// before the record held what new tokens are built from.
func (s *OAuthService) checkRefreshTokenBinding(tokenRecord *model.RefreshToken, cmd port.RotateRefreshTokenCommand) error {
	if tokenRecord.TenantID != cmd.TenantID || tokenRecord.ClientID != cmd.ClientID {
		return fmt.Errorf("%w: refresh token context boundary violation", port.ErrInvalidGrant)
	}
	if s.clock.Now().After(tokenRecord.ExpiresAt) {
		return fmt.Errorf("%w: refresh token has expired", port.ErrInvalidGrant)
	}
	if !tokenRecord.Complete() {
		return fmt.Errorf("%w: refresh token predates the claims it needs, sign in again", port.ErrInvalidGrant)
	}
	return nil
}

// refuseUnusableClient refuses the grant when the client, its group or its profile has been switched off since the token
// was issued, or when the profile no longer allows refreshing.
func (s *OAuthService) refuseUnusableClient(cmd port.RotateRefreshTokenCommand) error {
	if cmd.Application == nil || !cmd.Application.IsEnabled || cmd.ApplicationGroup == nil || !cmd.ApplicationGroup.IsEnabled ||
		cmd.ApplicationProfile == nil || !cmd.ApplicationProfile.IsEnabled {
		return fmt.Errorf("%w: %w: the client is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}
	if !slices.Contains(cmd.ApplicationProfile.GrantTypes, model.GrantTypeRefreshToken) {
		return fmt.Errorf("%w: the client may not use the refresh token grant", port.ErrInvalidGrant)
	}
	return nil
}

// refuseUnusableUser refuses the refresh grant for a user who may not sign in (the gate of every other way in) or who is gone. A
// failure to read the user is a failure of the server and is not taken for a refusal, so a fault of the storage does not look
// like a blocked account.
func (s *OAuthService) refuseUnusableUser(ctx context.Context, tenant *model.Tenant, token *model.RefreshToken) error {
	subject, err := uuid.Parse(token.Subject)
	if err != nil {
		return nil // a subject that is not a user profile (a client) has no account to gate
	}
	_, err = s.gatedUser(ctx, tenant.ID, token.PartitionAlias, subject)
	switch {
	case errors.Is(err, errUserGone):
		return fmt.Errorf("%w: the user of this refresh token no longer exists", port.ErrInvalidGrant)
	case errors.Is(err, errUserNotAllowed):
		return fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}
	return err
}

// revokeCompromisedFamily ends what a replayed refresh token belonged to: every token of its family, and the browser
// session, so the party that holds the stolen token and the one that holds the real one both have to sign in again. It
// publishes the reuse (critical: a refresh token used twice is the best sign there is of a stolen one) and returns the
// error the request is answered with. how says which way the reuse was found: the token was already used, or two requests
// used it at the same moment.
func (s *OAuthService) revokeCompromisedFamily(ctx context.Context, tenant *model.Tenant, tokenRecord *model.RefreshToken, how string) error {
	revoked := true
	if err := s.storage.RevokeRefreshTokenFamily(ctx, tokenRecord.TokenFamilyID); err != nil {
		revoked = false
		slog.Error("RotateRefreshToken: failed to revoke a compromised token family", "family", tokenRecord.TokenFamilyID, "err", err)
	}
	sessionEnded := false
	if sessionID, err := uuid.Parse(tokenRecord.SessionID); err == nil {
		if err := s.ssoUseCase.RevokeSession(ctx, tokenRecord.TenantID, sessionID); err != nil {
			slog.Error("RotateRefreshToken: failed to end the session of a compromised token family", "session_id", tokenRecord.SessionID, "err", err)
		} else {
			sessionEnded = true
			port.PublishAudit(ctx, s.event, sessionRevokedEvent(tenant, tokenRecord.TenantID, tokenRecord.Subject, tokenRecord.SessionID, auditReasonTokenReuse))
		}
	}
	s.auditRefreshTokenReuse(ctx, tenant, tokenRecord, how, revoked, sessionEnded)
	return fmt.Errorf("%w: %w: structural compromise detected - token family revoked", port.ErrInvalidGrant, errRefreshTokenReuse)
}

// auditRefreshTokenReuse publishes a RefreshTokenReuseDetectedEvent. The token is never recorded, not even in part: the
// family id, which names the lineage, and the id of the session tell an investigator which tokens and which sign-in were
// affected. The outcome is a denial when the family was revoked, and a failure when it could not be.
func (s *OAuthService) auditRefreshTokenReuse(ctx context.Context, tenant *model.Tenant, tokenRecord *model.RefreshToken, how string, revoked, sessionEnded bool) {
	outcome := model.AuditOutcomeDenied
	if !revoked {
		outcome = model.AuditOutcomeFailure
	}
	event := auditTenant(tenant, port.AuditEvent{
		Type:     model.RefreshTokenReuseDetectedEvent,
		Outcome:  outcome,
		Severity: model.AuditSeverityCritical,
		Actor:    port.AuditActor{Kind: model.AuditActorClient, ID: tokenRecord.ClientID},
		Target:   port.AuditTarget{Kind: "user", ID: tokenRecord.Subject},
		ClientID: tokenRecord.ClientID,
		Reason:   how,
		Details: map[string]string{
			"token_family":   tokenRecord.TokenFamilyID,
			"session_id":     tokenRecord.SessionID,
			"family_revoked": strconv.FormatBool(revoked),
			"session_ended":  strconv.FormatBool(sessionEnded),
		},
	})
	if event.TenantID == uuid.Nil {
		event.TenantID = tokenRecord.TenantID
	}
	port.PublishAudit(ctx, s.event, event)
}

// confirmationJKT is the thumbprint of the key a token is bound to; an unbound token has none.
func confirmationJKT(c *model.Confirmation) string {
	if c == nil {
		return ""
	}
	return c.JKT
}

// ExchangeClientCredentials executes machine-to-machine OAuth2 token issuance loops securely.
func (s *OAuthService) exchangeClientCredentials(ctx context.Context, cmd port.ExchangeClientCredentialsCommand) (*model.TokenSetResponse, error) {
	tenant, err := activeTenantFor(ctx, s.storage, cmd.Tenant, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}
	confirmation, err := s.confirmationFromProof(ctx, tenant, cmd.DPoPProof)
	if err != nil {
		return nil, err
	}

	// 1. Fetch client metadata context structures from storage to verify the grant capability ceiling
	profile := cmd.ApplicationProfile
	group := cmd.ApplicationGroup
	if profile == nil || group == nil {
		_, pr, gr, err := s.storage.GetApplicationByClientID(ctx, cmd.TenantID, cmd.ClientID)
		if err != nil {
			return nil, fmt.Errorf("oauth_service: client credentials target client unresolvable: %w", err)
		}
		profile = pr
		group = gr
	}

	// 2. Enforce that client credentials grant is explicitly whitelisted for this application profile
	grantAllowed := false
	for _, gt := range profile.GrantTypes {
		if gt == model.GrantTypeClientCredentials {
			grantAllowed = true
			break
		}
	}
	if !grantAllowed {
		return nil, fmt.Errorf("%w: client_credentials grant type not allowed for this client profile", port.ErrInvalidGrant)
	}

	// 4. Calculate target backend scopes configured on the group
	targetScopes := group.DefaultScopes

	// Dynamic Tenant Intersection Pass for M2M tokens.
	// Prevents accidental or malicious scope inflation outside of permitted tenant boundaries.
	if len(tenant.Config.PredefinedScopes) > 0 {
		var filteredScopes []string
		for _, requestedScope := range targetScopes {
			for _, predefinedScope := range tenant.Config.PredefinedScopes {
				if requestedScope == predefinedScope {
					filteredScopes = append(filteredScopes, requestedScope)
					break
				}
			}
		}
		if len(filteredScopes) > 0 {
			targetScopes = filteredScopes
		} else {
			// Security Fallback: If no configured scopes intersect with the tenant whitelist,
			// strip scopes entirely to prevent unauthorized system resource access.
			targetScopes = []string{}
		}
	}

	// 5. DELEGATE: Mint native machine tokens with completely zeroed out/nil IdP parameters and empty PartitionAlias.
	// This forces the minting routine to omit the 'pid' claim while providing the authoritative 'tid' claim.
	return s.mintTokensFromSession(ctx, tenant, mintTokensCommand{
		PartitionAlias:        "", // No human actor involved
		ClientID:              cmd.ClientID,
		Subject:               cmd.ClientID,     // For machine tokens, the subject is the ClientID itself (RFC 6749)
		SessionID:             uuid.NewString(), // Allocate a fresh tracking anchor for the backend lineage
		Scopes:                targetScopes,     // Securely tracking the tenant-filtered scopes list
		IdentityProviderID:    uuid.Nil,         // No IDP involved
		IdentityProviderAlias: "",
		ACR:                   "",  // ACR does not apply for M2M tokens
		AMR:                   nil, // AMR does not apply for M2M tokens
		Confirmation:          confirmation,
		ExistingTokenFamilyID: "",
		OverrideAudiences:     group.AllowedAudiences, // Inherit microservice resource audience footprints statelessly
		IsMachineToMachine:    true,                   // Suppresses generation of Refresh and ID Tokens completely
		Grant:                 model.GrantTypeClientCredentials,
	})
}

// The grants of the token endpoint. Each is its implementation and the publication of what it refused: a refusal is an
// IssueTokenFailedEvent with the grant and a code, and a success is the IssueTokenEvent that the mint publishes.

func (s *OAuthService) ExchangeCodeForTokens(ctx context.Context, cmd port.ExchangeCodeForTokensCommand) (*model.TokenSetResponse, error) {
	tokens, err := s.exchangeCodeForTokens(ctx, cmd)
	if err != nil {
		err = s.auditTokenRefused(ctx, tenantOfGrant(cmd.Tenant, cmd.TenantID), cmd.ClientID, model.GrantTypeAuthorizationCode, err)
	}
	return tokens, err
}

func (s *OAuthService) RotateRefreshToken(ctx context.Context, cmd port.RotateRefreshTokenCommand) (*model.TokenSetResponse, error) {
	tokens, err := s.rotateRefreshToken(ctx, cmd)
	if err != nil {
		err = s.auditTokenRefused(ctx, tenantOfGrant(cmd.Tenant, cmd.TenantID), cmd.ClientID, model.GrantTypeRefreshToken, err)
	}
	return tokens, err
}

func (s *OAuthService) ExchangeExternalToken(ctx context.Context, tenantID uuid.UUID, clientID, subjectToken string, subjectTokenType model.TokenType) (*model.TokenSetResponse, error) {
	tokens, err := s.exchangeExternalToken(ctx, tenantID, clientID, subjectToken, subjectTokenType)
	if err != nil {
		err = s.auditTokenRefused(ctx, tenantOfGrant(nil, tenantID), clientID, model.GrantTypeTokenExchange, err)
	}
	return tokens, err
}

func (s *OAuthService) ExchangeClientCredentials(ctx context.Context, cmd port.ExchangeClientCredentialsCommand) (*model.TokenSetResponse, error) {
	tokens, err := s.exchangeClientCredentials(ctx, cmd)
	if err != nil {
		err = s.auditTokenRefused(ctx, tenantOfGrant(cmd.Tenant, cmd.TenantID), cmd.ClientID, model.GrantTypeClientCredentials, err)
	}
	return tokens, err
}

// tenantOfGrant is the tenant of a request for the event of its refusal: the one the request carried, or just its id, which
// is all that is known when the refusal was that the tenant could not be used.
func tenantOfGrant(tenant *model.Tenant, id uuid.UUID) *model.Tenant {
	if tenant != nil {
		return tenant
	}
	return &model.Tenant{ID: id}
}
