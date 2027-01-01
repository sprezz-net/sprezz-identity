package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// mintTokensFromSession converts an authorized authentication context into a signed stateless JWT pair [5.7].
func (s *OAuthService) mintTokensFromSession(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand) (*model.TokenSetResponse, error) {
	// 1. Fetch the target application metadata profile to compute accurate lifetimes
	app := cmd.Application
	profile := cmd.ApplicationProfile
	group := cmd.ApplicationGroup

	if app == nil || profile == nil || group == nil {
		ap, pr, gr, err := s.storage.GetApplicationByClientID(ctx, tenant.ID, cmd.ClientID)
		if err != nil {
			return nil, fmt.Errorf("oauth_service: target client application unresolvable: %w", err)
		}
		app = ap
		profile = pr
		group = gr
	}

	// Ironclad Safety Gate: Deny token rotation if any single entity node is administratively suspended [5.7]
	if app == nil || !app.IsEnabled {
		return nil, fmt.Errorf("%w: %w: target application is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}
	if group == nil || !group.IsEnabled {
		return nil, fmt.Errorf("%w: %w: target application group is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}
	if profile == nil || !profile.IsEnabled {
		return nil, fmt.Errorf("%w: %w: target application profile is disabled", port.ErrInvalidGrant, port.ErrClientDisabled)
	}

	now := s.clock.Now()
	accessTokenExpiration := now.Add(profile.AccessTokenLifetime)
	idTokenExpiration := now.Add(profile.IDTokenLifetime)
	refreshTokenExpiration := now.Add(profile.RefreshTokenLifetime)

	// Compile target audiences dynamically if not explicitly overridden [5.7]
	targetAudiences := cmd.OverrideAudiences
	if len(targetAudiences) == 0 {
		targetAudiences = []string{cmd.ClientID}
		if len(group.AllowedAudiences) > 0 {
			for _, aud := range group.AllowedAudiences {
				if aud != cmd.ClientID {
					targetAudiences = append(targetAudiences, aud)
				}
			}
		}
	}

	// 2. Assemble Token Claims utilizing the flattened embedded BaseTokenClaims layout format

	if cmd.IsMachineToMachine {
		// No human actor is involved
		cmd.ACR = ""
		cmd.AMR = nil
		cmd.PartitionAlias = ""
	}

	accessTokenClaims := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			Issuer:                tenant.GetBaseURI(),
			Subject:               cmd.Subject,
			ExpiresAt:             accessTokenExpiration.Unix(),
			IssuedAt:              now.Unix(),
			TokenID:               uuid.New().String(),
			TenantID:              tenant.ID,
			ClientID:              cmd.ClientID,
			SessionID:             cmd.SessionID,
			IdentityProviderID:    cmd.IdentityProviderID,
			IdentityProviderAlias: cmd.IdentityProviderAlias,
			ACR:                   cmd.ACR,
			AMR:                   cmd.AMR,
			Confirmation:          cmd.Confirmation,
		},
		Audiences:      targetAudiences,
		PartitionAlias: cmd.PartitionAlias,
		Scopes:         cmd.Scopes,
	}

	// 3. Cryptographically sign the target access token via the driving ports layer
	signedAccessToken, err := s.crypto.SignAccessToken(ctx, accessTokenClaims, profile.SigningAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: access token signature sequence failed: %w", err)
	}

	var signedIDToken string
	var refreshTokenID string
	var issuedFamily string

	if !cmd.IsMachineToMachine {
		// ------------------------------------------------------------------------
		// OIDC ID TOKEN GENERATION PIPELINE (OIDCTokenClaims) [5.7]
		// ------------------------------------------------------------------------
		isOpenIDRequested := false
		for _, sc := range cmd.Scopes {
			if sc == "openid" {
				isOpenIDRequested = true
				break
			}
		}

		if isOpenIDRequested {
			parsedSubUUID, err := uuid.Parse(cmd.Subject)
			if err == nil {
				// Pull user details securely scoping via the stateless alias partition filter
				userProfile, _ := s.storage.GetUserProfileByIDAndPartitionAlias(ctx, tenant.ID, cmd.PartitionAlias, parsedSubUUID)

				idTokenClaims := model.OIDCTokenClaims{
					BaseTokenClaims: model.BaseTokenClaims{
						Issuer:                tenant.GetBaseURI(),
						Subject:               cmd.Subject,
						ExpiresAt:             idTokenExpiration.Unix(),
						IssuedAt:              now.Unix(),
						TokenID:               uuid.New().String(),
						TenantID:              tenant.ID,
						ClientID:              cmd.ClientID,
						SessionID:             cmd.SessionID,
						IdentityProviderID:    cmd.IdentityProviderID,
						IdentityProviderAlias: cmd.IdentityProviderAlias,
						ACR:                   cmd.ACR,
						AMR:                   cmd.AMR,
						Confirmation:          cmd.Confirmation,
					},
					Audience: cmd.ClientID, // OIDC tokens are always bound to the clientID as audience
					AuthTime: now.Unix(),   // Binds local baseline token completion anchor
				}

				if userProfile != nil {
					idTokenClaims.Name = userProfile.Name
					idTokenClaims.GivenName = userProfile.FirstName
					idTokenClaims.FamilyName = userProfile.LastName
					idTokenClaims.PreferredUsername = userProfile.PreferredUsername
					idTokenClaims.Email = userProfile.Email
					idTokenClaims.EmailVerified = userProfile.EmailVerified
				}

				signedIDToken, err = s.crypto.SignIDToken(ctx, idTokenClaims, cmd.Scopes, profile.SigningAlgorithm)
				if err != nil {
					return nil, fmt.Errorf("oauth_service: failed to sign oidc id_token payload: %w", err)
				}
			}
		}

		// 4. Structure and persist the Single-Use Refresh Token track to the database registry
		rtBuffer := make([]byte, 32)
		if _, err := rand.Read(rtBuffer); err != nil {
			return nil, fmt.Errorf("oauth_service: random bytes generation failure: %w", err)
		}
		refreshTokenID = base64.RawURLEncoding.EncodeToString(rtBuffer)

		tokenFamilyID := cmd.ExistingTokenFamilyID
		if tokenFamilyID == "" {
			familyBuffer := make([]byte, 32)
			if _, err := rand.Read(familyBuffer); err == nil {
				tokenFamilyID = base64.RawURLEncoding.EncodeToString(familyBuffer)
			}
		}
		issuedFamily = tokenFamilyID

		dbRefreshToken := model.RefreshToken{
			TokenID:               refreshTokenID,
			TenantID:              tenant.ID,
			ClientID:              cmd.ClientID,
			Subject:               cmd.Subject,
			Scopes:                cmd.Scopes,
			TokenFamilyID:         tokenFamilyID,
			IsUsed:                false,
			ExpiresAt:             refreshTokenExpiration,
			CreatedAt:             now,
			IdentityProviderID:    cmd.IdentityProviderID,
			IdentityProviderAlias: cmd.IdentityProviderAlias,
			SessionID:             cmd.SessionID,
			// What the next access token is built from, since the refresh request brings nothing but this token.
			PartitionAlias:  cmd.PartitionAlias,
			ACR:             cmd.ACR,
			AMR:             cmd.AMR,
			Audiences:       targetAudiences,
			ConfirmationJKT: confirmationJKT(cmd.Confirmation),
		}

		if err := s.storage.SaveRefreshToken(ctx, dbRefreshToken); err != nil {
			return nil, fmt.Errorf("oauth_service: failed to log token lineage tracking state: %w", err)
		}
	}

	s.auditTokensIssued(ctx, tenant, issuedTokens{
		grant: cmd.Grant, clientID: cmd.ClientID, subject: cmd.Subject, machine: cmd.IsMachineToMachine, scopes: cmd.Scopes,
		audiences: targetAudiences, jti: accessTokenClaims.TokenID, family: tokenFamilyOf(refreshTokenID, cmd.ExistingTokenFamilyID, issuedFamily),
		sessionID: cmd.SessionID, bound: cmd.Confirmation != nil, idToken: signedIDToken != "", refresh: refreshTokenID != "",
		expiresIn: int64(profile.AccessTokenLifetime.Seconds()), extra: cmd.AuditExtra,
	})

	return &model.TokenSetResponse{
		AccessToken:  signedAccessToken,
		IDToken:      signedIDToken,
		RefreshToken: refreshTokenID,
		TokenType:    tokenSchemeOf(cmd.Confirmation),
		ExpiresIn:    int64(profile.AccessTokenLifetime.Seconds()),
	}, nil
}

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
	user, err := s.storage.GetUserProfileByIDAndPartitionAlias(ctx, tenant.ID, token.PartitionAlias, subject)
	if errors.Is(err, port.ErrUserProfileNotFound) {
		return fmt.Errorf("%w: the user of this refresh token no longer exists", port.ErrInvalidGrant)
	}
	if err != nil {
		return fmt.Errorf("oauth_service: could not read the user of the refresh token: %w", err)
	}
	if allowed, gateErr := user.IsLoginAllowed(); !allowed {
		return fmt.Errorf("%w: the user is not allowed to sign in: %w", port.ErrInvalidGrant, gateErr)
	}
	return nil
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

// ExchangeExternalToken executes an RFC 8693 compliant Token Exchange workflow,
// translating external provider assertions into native stateless system token sets [5.7].
func (s *OAuthService) exchangeExternalToken(
	ctx context.Context,
	tenantID uuid.UUID,
	clientID string,
	subjectToken string,
	subjectTokenType model.TokenType,
) (*model.TokenSetResponse, error) {
	slog.Debug("ExchangeExternalToken: starting token exchange", "tenant_id", tenantID, "client_id", clientID, "subject_token_type", subjectTokenType)

	if _, err := ensureTenantActive(ctx, s.storage, tenantID); err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}

	// 1. Enforce strict RFC 8693 standard incoming subject token profile constraints [5.7]
	if subjectTokenType != model.TokenTypeIDToken {
		slog.Error("ExchangeExternalToken: unsupported subject token type profile", "type", subjectTokenType)
		return nil, fmt.Errorf("%w: unsupported subject token type profile", port.ErrInvalidGrant)
	}

	// 2. Extract routing parameters unverified securely via our decoupled port helper
	rawIssuer, rawEmail, err := s.crypto.ExtractUnverifiedMetadata(subjectToken)
	if err != nil {
		slog.Error("ExchangeExternalToken: metadata extraction failed", "err", err)
		return nil, fmt.Errorf("%w: metadata extraction failed: %w", port.ErrInvalidGrant, err)
	}

	slog.Debug("ExchangeExternalToken: unverified token claims extracted", "iss", rawIssuer, "email", rawEmail)
	if rawIssuer == "" {
		slog.Error("ExchangeExternalToken: token is missing mandatory issuer identity assertions")
		return nil, fmt.Errorf("%w: token is missing mandatory issuer identity assertions", port.ErrInvalidGrant)
	}

	// 3. Resolve and verify the specific Identity Provider by its explicit issuer string
	activeProvider, err := s.matchIdentityProvider(ctx, tenantID, rawIssuer, rawEmail)
	if err != nil {
		slog.Error("ExchangeExternalToken: external token issuer unrecognized or unmapped", "iss", rawIssuer, "err", err)
		return nil, fmt.Errorf("%w: external token issuer is unrecognized or unmapped for this tenant: %w", port.ErrInvalidGrant, err)
	}

	slog.Debug("ExchangeExternalToken: matched identity provider", "id", activeProvider.ID, "alias", activeProvider.Alias, "partition_id", activeProvider.PartitionID)

	if !activeProvider.Enabled {
		return nil, fmt.Errorf("%w: resolved federated identity provider is administratively deactivated", port.ErrInvalidGrant)
	}

	// 4. Highly optimized unified delegation pass out to our decoupled crypto port perimeter!
	externalClaims, err := s.crypto.ParseAndVerifyExternalToken(ctx, subjectToken, activeProvider.Config.JwksURI, activeProvider.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: cryptographic token signature verification failed: %w", port.ErrInvalidGrant, err)
	}

	// 5. Reference the pure domain values directly from our extracted claims data struct container
	slog.Debug("ExchangeExternalToken: cryptographic signature verified successfully", "sub", externalClaims.Subject, "email", externalClaims.Email, "email_verified", externalClaims.EmailVerified)
	if externalClaims.Subject == "" || externalClaims.Email == "" {
		slog.Error("ExchangeExternalToken: external identity assertions missing mandatory subject or email mapping credentials")
		return nil, fmt.Errorf("%w: external identity assertions missing mandatory credentials", port.ErrInvalidGrant)
	}

	// 6. Fetch client metadata profiles to enforce lifecycle security gates and gather whitelists [5.7]
	app, profile, group, err := s.storage.GetApplicationByClientID(ctx, tenantID, clientID)
	if err != nil {
		slog.Error("ExchangeExternalToken: target client application unresolvable", "client_id", clientID, "err", err)
		return nil, fmt.Errorf("oauth_service: target client application unresolvable: %w", err)
	}

	if app == nil || !app.IsEnabled || group == nil || !group.IsEnabled || profile == nil || !profile.IsEnabled {
		slog.Error("ExchangeExternalToken: target application architecture context is deactivated", "client_id", clientID)
		return nil, fmt.Errorf("%w: %w: target application architecture context is deactivated", port.ErrInvalidGrant, port.ErrClientDisabled)
	}

	// 7. Enforce that the application group is strictly bound to this Identity Provider [5.7]
	idpPermitted := false
	slog.Debug("ExchangeExternalToken: verifying group allowed IDPs", "group_id", group.ID, "group_name", group.GroupName, "allowed_ids", group.AllowedIDPIDs, "provider_id", activeProvider.ID)
	for _, allowedIDP := range group.AllowedIDPIDs {
		if allowedIDP == activeProvider.ID {
			idpPermitted = true
			break
		}
	}
	if !idpPermitted {
		slog.Error("ExchangeExternalToken: identity provider is not authorized for use with this application client group", "group_allowed", group.AllowedIDPIDs, "provider_id", activeProvider.ID)
		return nil, fmt.Errorf("%w: identity provider is not authorized for use with this application client group", port.ErrInvalidGrant)
	}

	// 8. Namespace Translation: Resolve partition tracking models to pass string aliases forward to tokens [5.7]
	partition, err := s.storage.GetPartitionByID(ctx, tenantID, activeProvider.PartitionID)
	if err != nil {
		slog.Error("ExchangeExternalToken: failed to resolve partition tracking metadata", "partition_id", activeProvider.PartitionID, "err", err)
		return nil, fmt.Errorf("oauth_service: failed to resolve partition tracking metadata: %w", err)
	}

	// 9. Search local records strictly within the matched provider's specific PartitionID [5.7]
	userProfile, err := s.findUserProfile(ctx, tenantID, activeProvider, externalClaims.Subject, externalClaims.Email, externalClaims.EmailVerified)
	if err != nil {
		return nil, fmt.Errorf("%w: profile correlation or linkage registration rejected: %w", port.ErrInvalidGrant, err)
	}

	// 10. A user that may not sign in may not get tokens either, however the provider vouches for them: the same gate as the
	// password sign-in and the federated callback (a blocked, deactivated or not yet approved account is refused).
	if allowed, gateErr := userProfile.IsLoginAllowed(); !allowed {
		slog.Warn("ExchangeExternalToken: the user is not allowed to sign in", "user_id", userProfile.ID, "err", gateErr)
		return nil, fmt.Errorf("%w: the user is not allowed to sign in: %w", port.ErrInvalidGrant, gateErr)
	}

	// 11. Count the login on the coupled identity.
	now := s.clock.Now()
	err = s.storage.TrackUserLogin(ctx, tenantID, userProfile.PartitionID, userProfile.ID, activeProvider.ID, externalClaims.Subject, now)
	if err != nil {
		slog.Error("ExchangeExternalToken: failed to execute unified federated login tracking", "err", err)
	}

	// 12. Session to client tracking [Section 5.7]
	// Generate fresh session lineage anchors for token exchange branches
	sessionID := uuid.NewString()
	// Dynamically register that this federated identity entrance binds the app to single sign-out rules
	if err := s.storage.RecordClientSessionLink(ctx, tenantID, sessionID, clientID, now); err != nil {
		return nil, fmt.Errorf("oauth_service: failed to log client session association during exchange: %w", err)
	}

	tenant, err := ensureTenantActive(ctx, s.storage, tenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: failed to resolve tenant boundaries: %w", err)
	}

	// 13. Calculate target scopes dynamically out of your group configurations
	// instead of passing a hardcoded static string array.
	targetScopes := group.DefaultScopes
	if len(targetScopes) == 0 {
		// Standard OIDC fallback boundary if no custom defaults are configured on the group
		targetScopes = []string{"openid", "profile", "email"}
	}

	// Dynamic Tenant Intersection Pass: Ensure the final scopes list strictly respects
	// the parent tenant predefined capability ceiling boundaries.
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
		// If the intersection calculation filters down cleanly, promote the sandboxed array
		if len(filteredScopes) > 0 {
			targetScopes = filteredScopes
		}
	}

	return s.mintTokensFromSession(ctx, tenant, mintTokensCommand{
		PartitionAlias:        partition.AliasName,
		ClientID:              clientID,
		Subject:               userProfile.ID.String(),
		SessionID:             sessionID,
		Scopes:                targetScopes,
		IdentityProviderID:    activeProvider.ID,
		IdentityProviderAlias: activeProvider.Alias,
		ACR:                   externalClaims.ACR,
		AMR:                   externalClaims.AMR,
		Confirmation:          nil,
		ExistingTokenFamilyID: "",
		OverrideAudiences:     group.AllowedAudiences,
		Application:           app,
		ApplicationProfile:    profile,
		ApplicationGroup:      group,
		Grant:                 model.GrantTypeTokenExchange,
		AuditExtra:            map[string]string{"subject_token_type": string(subjectTokenType), "external_issuer": rawIssuer},
	})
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
