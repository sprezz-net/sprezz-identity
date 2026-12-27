package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// ProcessAuthorizeRequest coordinates the multi-stage validation, parameters consolidation,
// and execution routing for standard browser-initiated authorization requests.
func (s *OAuthService) ProcessAuthorizeRequest(ctx context.Context, cmd port.AuthorizeRequestCommand) (*port.AuthorizeExecutionResult, error) {
	if cmd.RequestURI != "" {
		if !strings.HasPrefix(cmd.RequestURI, model.URIPrefixPAR) {
			return nil, fmt.Errorf("%w: invalid request_uri scheme prefix", port.ErrInvalidRequest)
		}

		// Perform a destructive read: Atomically retrieve and delete the PAR cache allocation row
		par, err := s.getAndConsumePAR(ctx, cmd.TenantID, cmd.RequestURI)
		if err != nil {
			return nil, fmt.Errorf("%w: request_uri is invalid, expired, or replayed", port.ErrInvalidRequest)
		}

		// Prevent Client Impersonation / Parameter Tampering attacks [RFC 9126 Section 4]
		if cmd.ClientID != "" && cmd.ClientID != par.ClientID {
			return nil, fmt.Errorf("%w: client_id mismatch against pushed authorization session parameters", port.ErrInvalidClient)
		}

		// Re-map the state context elements cleanly onto our local execution variables
		cmd.ClientID = par.ClientID
		cmd.RedirectURI = par.RedirectURI
		cmd.CodeChallenge = par.CodeChallenge
		cmd.ChallengeMethod = par.ChallengeMethod
		cmd.IDPHint = par.IDPHint
		cmd.State = par.State
		cmd.Nonce = par.Nonce
		cmd.ACRValues = par.ACRValues
		cmd.Scopes = par.Scopes
	}

	if err := s.validator.ValidateState(ctx, cmd.State); err != nil {
		return nil, fmt.Errorf("%w: state parameters failed verification: %w", port.ErrInvalidRequest, err)
	}
	if cmd.ClientID == "" {
		return nil, fmt.Errorf("%w: client_id parameter is mandatory", port.ErrInvalidRequest)
	}

	tenant, err := ensureTenantActive(ctx, s.storage, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: tenant unavailable: %w", err)
	}

	app, profile, group, err := s.storage.GetApplicationByClientID(ctx, cmd.TenantID, cmd.ClientID)
	if err != nil {
		return nil, fmt.Errorf("%w: target application unresolvable: %w", port.ErrInvalidClient, err)
	}
	if app == nil || !app.IsEnabled {
		return nil, fmt.Errorf("%s: target application is disabled", port.ErrInvalidClient)
	}
	if group == nil || !group.IsEnabled {
		return nil, fmt.Errorf("%s: target application group is disabled", port.ErrInvalidClient)
	}
	if profile == nil || !profile.IsEnabled {
		return nil, fmt.Errorf("%s: target application profile is disabled", port.ErrInvalidClient)
	}

	if err := s.checkPKCERequest(ctx, tenant, app, profile, cmd.CodeChallenge, cmd.ChallengeMethod); err != nil {
		return nil, err
	}

	// 2. Resolve optional redirect_uri fallbacks via pre-registered application groups
	redirectURI := cmd.RedirectURI
	if redirectURI == "" && group != nil {
		// First Track: Attempt to inherit the explicit scalar field definition
		if group.RedirectURI != "" {
			redirectURI = group.RedirectURI
		} else if len(group.RedirectURIs) > 0 {
			// Second Track: Fall back to the head entry of the whitelisted configuration slice array
			redirectURI = group.RedirectURIs[0]
		}
	}
	if redirectURI == "" {
		return nil, fmt.Errorf("%w: redirect_uri parameter missing and no pre-registered defaults exist", port.ErrInvalidRequest)
	}

	if err := s.validator.ValidateRedirect(ctx, tenant, group, redirectURI); err != nil {
		return nil, fmt.Errorf("%w: redirect_uri is not white-listed: %w", port.ErrInvalidRequest, err)
	}

	activeProvider, truePartitionID, err := s.resolveClientRouting(ctx, cmd.TenantID, group, cmd.IDPHint)
	if err != nil {
		return nil, fmt.Errorf("%w: structural routing calculation failed: %w", port.ErrInvalidRequest, err)
	}

	// Strict Multi-Partition Cookie isolation guard:
	// If the active session is associated with a different partition than the
	// client's target partition, treat the user as unauthenticated for this request.
	// The signed-in session lives in the cookie of the partition the client signs in to, which only the routing above
	// knows; the transport layer just hands over the cookies.
	if cmd.ActiveSession == nil && len(cmd.Cookies) > 0 {
		if active, err := s.ssoUseCase.ResolvePartitionSession(ctx, cmd.TenantID, truePartitionID, cmd.Cookies); err == nil {
			cmd.ActiveSession = active
		}
	}
	if cmd.ActiveSession != nil && cmd.ActiveSession.PartitionID != truePartitionID {
		cmd.ActiveSession = nil // Invalidate session context for this cross-partition request
	}

	now := s.clock.Now()
	// ------------------------------------------------------------------------
	// BRANCH A: User is unauthenticated -> Stage Interaction Session & Handshake
	// ------------------------------------------------------------------------
	if cmd.ActiveSession == nil {
		sessionACR := cmd.ACRValues
		if cmd.ClaimsJSON != "" {
			sessionACR = cmd.ClaimsJSON
		}

		// The pending session binds this flow to the browser that started it. A browser that already has one (a second
		// tab, or a retry) keeps it; otherwise a new one is created and its cookie is returned below.
		flow, err := s.ssoUseCase.StartFlow(ctx, port.StartFlowCommand{
			TenantID:    cmd.TenantID,
			PartitionID: truePartitionID,
			Cookies:     cmd.Cookies,
			RequestHost: cmd.RequestHost,
		})
		if err != nil {
			return nil, fmt.Errorf("oauth_service: could not start the sign-in: %w", err)
		}

		interaction := model.InteractionSession{
			ID:              uuid.New(),
			TenantID:        cmd.TenantID,
			PartitionID:     truePartitionID,
			ClientID:        cmd.ClientID,
			RedirectURI:     redirectURI,
			CodeChallenge:   cmd.CodeChallenge,
			ChallengeMethod: cmd.ChallengeMethod,
			IDPHint:         cmd.IDPHint,
			ExpiresAt:       now.Add(10 * time.Minute),
			State:           cmd.State,
			Nonce:           cmd.Nonce,
			ACRValues:       sessionACR, // TODO Add AMR
			SessionID:       flow.Session.ID,
		}

		// Persist strictly as an internal Interaction Session.
		if err := s.storage.SaveInteractionSession(ctx, interaction); err != nil {
			return nil, fmt.Errorf("oauth_service: transient session storage failure: %w", err)
		}

		result := &port.AuthorizeExecutionResult{
			Action:      port.ActionRedirectToLoginUI,
			RedirectURL: port.RouteWebLogin + "?tx=" + interaction.ID.String(),
		}
		if flow.Cookie != nil {
			result.HasCookieIntent = true
			result.CookieName = flow.Cookie.CookieName
			result.CookieValue = flow.Cookie.CookieValue
			result.CookieMaxAge = flow.Cookie.MaxAge
			result.CookieSecure = flow.Cookie.Secure
		}
		return result, nil
	}

	// ------------------------------------------------------------------------
	// BRANCH B: User is authenticated -> Generate Single-Use Authorization Code
	// ------------------------------------------------------------------------
	code := uuid.NewString()
	reachedACR := s.validator.CompileSessionAssuranceToClientACR(tenant, activeProvider, "", nil)
	if reachedACR == "" {
		reachedACR = "aal1" // TODO Review if this should be empty otherwise
	}

	subjectID := cmd.ActiveSession.UserProfileID.String()

	if len(cmd.Scopes) > 0 {
		if err := s.validator.ValidateScopes(ctx, tenant, group, cmd.Scopes); err != nil {
			return nil, fmt.Errorf("%w: requested scopes deviate from whitelists: %w", port.ErrInvalidRequest, err)
		}
	}

	grantedScopes := cmd.Scopes
	if len(grantedScopes) == 0 {
		grantedScopes = group.DefaultScopes
	}

	authSession := model.AuthorizationCodeSession{
		Code:                  code,
		TenantID:              cmd.TenantID,
		PartitionID:           truePartitionID,
		ClientID:              cmd.ClientID,
		Subject:               subjectID,
		CodeChallenge:         cmd.CodeChallenge,
		ChallengeMethod:       cmd.ChallengeMethod,
		RedirectURI:           redirectURI,
		Scopes:                grantedScopes,
		ExpiresAt:             now.Add(5 * time.Minute),
		SessionID:             cmd.ActiveSession.ID.String(),
		State:                 cmd.State,
		Nonce:                 cmd.Nonce,
		IdentityProviderID:    activeProvider.ID,
		IdentityProviderAlias: activeProvider.Alias,
		ACRValues:             reachedACR, // TODO Add AMR
	}

	if err := s.saveAuthSession(ctx, authSession); err != nil {
		return nil, fmt.Errorf("oauth_service: authorization code storage failure: %w", err)
	}

	v := url.Values{}
	v.Set("code", code)
	if cmd.State != "" {
		v.Set("state", cmd.State)
	}
	v.Set("iss", tenant.GetBaseURI())

	finalRedirectURL := redirectURI
	if strings.Contains(finalRedirectURL, "?") {
		finalRedirectURL += "&" + v.Encode()
	} else {
		finalRedirectURL += "?" + v.Encode()
	}

	return &port.AuthorizeExecutionResult{
		Action:          port.ActionEmitAuthorizationCode,
		RedirectURL:     finalRedirectURL,
		HasCookieIntent: false,
	}, nil
}

func (s *OAuthService) saveAuthSession(ctx context.Context, session model.AuthorizationCodeSession) error {
	if session.Code == "" {
		return errors.New("authorize code must not be empty")
	}
	if session.RedirectURI == "" {
		return errors.New("redirect_uri must not be empty")
	}
	return s.storage.SaveAuthSession(ctx, session)
}

func (s *OAuthService) savePAR(ctx context.Context, req model.PushedAuthorizationRequest) error {
	return s.storage.SavePAR(ctx, req)
}

func (s *OAuthService) getAndConsumePAR(ctx context.Context, tenantID uuid.UUID, requestURI string) (*model.PushedAuthorizationRequest, error) {
	return s.storage.GetAndConsumePAR(ctx, tenantID, requestURI)
}

// ProcessPushedAuthorization executes standard RFC 9126 parameters harvesting, whitelisting,
// and commits short-lived allocation markers back to transactional caching stores.
func (s *OAuthService) ProcessPushedAuthorization(ctx context.Context, cmd port.PushedAuthCommand) (*port.PushedAuthResponse, error) {
	// 1. Enforce strict confidential client authentication gating per RFC 9126 Section 2
	if !cmd.IsClientAuthenticated {
		return nil, fmt.Errorf("%w: pushed authorization requests mandate client authentication", port.ErrInvalidClient)
	}

	tenant, err := ensureTenantActive(ctx, s.storage, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: tenant unavailable: %w", err)
	}

	app, profile, group, err := s.storage.GetApplicationByClientID(ctx, cmd.TenantID, cmd.ClientID)
	if err != nil {
		return nil, fmt.Errorf("%w: target application unresolvable: %w", port.ErrInvalidClient, err)
	}
	if app == nil || !app.IsEnabled {
		return nil, fmt.Errorf("%s: target application is disabled", port.ErrInvalidClient)
	}
	if group == nil || !group.IsEnabled {
		return nil, fmt.Errorf("%s: target application group is disabled", port.ErrInvalidClient)
	}
	if profile == nil || !profile.IsEnabled {
		return nil, fmt.Errorf("%s: target application profile is disabled", port.ErrInvalidClient)
	}

	if err := s.checkPKCERequest(ctx, tenant, app, profile, cmd.CodeChallenge, cmd.ChallengeMethod); err != nil {
		return nil, err
	}

	// 2. Resolve optional redirect_uri fallbacks via pre-registered application groups
	redirectURI := cmd.RedirectURI
	if redirectURI == "" && group != nil {
		if group.RedirectURI != "" {
			redirectURI = group.RedirectURI
		} else if len(group.RedirectURIs) > 0 {
			redirectURI = group.RedirectURIs[0]
		}
	}

	if redirectURI == "" {
		return nil, fmt.Errorf("%w: redirect_uri parameter missing and no pre-registered defaults exist", port.ErrInvalidRequest)
	}

	if err := s.validator.ValidateRedirect(ctx, tenant, group, redirectURI); err != nil {
		return nil, fmt.Errorf("%w: redirect_uri is not white-listed: %w", port.ErrInvalidRequest, err)
	}

	if err := s.validator.ValidateScopes(ctx, tenant, group, cmd.Scopes); err != nil {
		return nil, fmt.Errorf("%w: requested scopes deviate from whitelists: %w", port.ErrInvalidRequest, err)
	}

	// 3. Centralized Client Identity Provider Router to bind the target partition context early
	activeProvider, truePartitionID, err := s.resolveClientRouting(ctx, cmd.TenantID, group, cmd.IDPHint)
	if err != nil {
		return nil, fmt.Errorf("%w: structural routing calculation failed: %w", port.ErrInvalidRequest, err)
	}

	// 4. Generate high-entropy single-use request token handle strings
	requestUUID := uuid.New().String()
	requestURI := model.URIPrefixPAR + requestUUID
	lifespan := 5 * time.Minute
	expirationWindow := s.clock.Now().Add(lifespan)

	parRecord := model.PushedAuthorizationRequest{
		RequestURI:            requestURI,
		TenantID:              cmd.TenantID,
		PartitionID:           truePartitionID,
		ClientID:              cmd.ClientID,
		RedirectURI:           redirectURI,
		CodeChallenge:         cmd.CodeChallenge,
		ChallengeMethod:       cmd.ChallengeMethod,
		Scopes:                cmd.Scopes,
		State:                 cmd.State,
		Nonce:                 cmd.Nonce,
		IDPHint:               cmd.IDPHint,
		ACRValues:             cmd.ACRValues,
		ExpiresAt:             expirationWindow,
		IdentityProviderID:    activeProvider.ID,
		IdentityProviderAlias: activeProvider.Alias,
	}

	// Route write state operation natively through your unexported helper
	if err := s.savePAR(ctx, parRecord); err != nil {
		return nil, fmt.Errorf("oauth_service: failed to commit pushed authorization markers: %w", err)
	}

	return &port.PushedAuthResponse{
		RequestURI: requestURI,
		ExpiresIn:  int64(lifespan.Seconds()),
	}, nil
}

// ResolveClientRouting handles the identity provider evaluation within precise partition constraints
func (s *OAuthService) resolveClientRouting(
	ctx context.Context,
	tenantID uuid.UUID,
	group *model.ApplicationGroup,
	idpHint string,
) (*model.IdentityProvider, int64, error) {
	if len(group.AllowedIDPIDs) == 0 {
		return nil, 0, errors.New("routing: client group configuration has no permitted identity providers mapped")
	}

	// Fetches target configurations using the type-safe uuid slice
	permittedIDPs, err := s.storage.GetIdentityProvidersByUUIDs(ctx, tenantID, group.AllowedIDPIDs)
	if err != nil {
		return nil, 0, fmt.Errorf("routing: failed to resolve identity provider configurations: %w", err)
	}
	if len(permittedIDPs) == 0 {
		return nil, 0, errors.New("routing: no active identity provider configurations could be loaded for this group")
	}

	var selectedIDP *model.IdentityProvider

	if len(permittedIDPs) == 1 {
		selectedIDP = &permittedIDPs[0]
	} else {
		// If an outbound login request forwards an explicit idp_hint string alias (e.g., ?idp_hint=okta)
		if idpHint != "" {
			for i := range permittedIDPs {
				if permittedIDPs[i].Enabled && permittedIDPs[i].Alias == idpHint {
					selectedIDP = &permittedIDPs[i]
					break
				}
			}
		}

		// Falls back to checking group.DefaultIDPID matching the uuid pointer field
		if selectedIDP == nil && group.DefaultIDPID != nil {
			for i := range permittedIDPs {
				if permittedIDPs[i].Enabled && permittedIDPs[i].ID == *group.DefaultIDPID {
					selectedIDP = &permittedIDPs[i]
					break
				}
			}
		}
	}

	if selectedIDP == nil || !selectedIDP.Enabled {
		return nil, 0, errors.New("routing: unable to determine an active target identity provider route for this client group")
	}

	if selectedIDP.PartitionID == 0 {
		return nil, 0, fmt.Errorf("routing: target identity provider %s is missing its mandatory structural partition assignment", selectedIDP.Alias)
	}

	return selectedIDP, selectedIDP.PartitionID, nil
}

func (s *OAuthService) matchIdentityProvider(ctx context.Context, tenantID uuid.UUID, iss string, email string) (*model.IdentityProvider, error) {
	// 1. Fetch active providers strictly within the boundaries of the isolated tenant space
	providers, err := s.storage.GetEnabledIdentityProviders(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("get enabled identity providers: %w", err)
	}

	// 2. Evaluate exact configuration issuer URL mappings
	if p := matchExactIssuer(providers, iss); p != nil {
		return p, nil
	}

	// 3. Fall back to evaluating domain suffix whitelist aliases (e.g., corporate routing)
	if p := matchDomainAlias(providers, email); p != nil {
		return p, nil
	}

	// 4. Ultimate fallback to standard federated channels if no specialized route matches
	if p := fallbackNonPasswordProvider(providers); p != nil {
		return p, nil
	}

	return nil, errors.New("no matching identity provider found")
}

func matchExactIssuer(providers []model.IdentityProvider, iss string) *model.IdentityProvider {
	for i := range providers {
		if providers[i].Issuer != "" && providers[i].Issuer == iss {
			return &providers[i]
		}
	}
	return nil
}

func matchDomainAlias(providers []model.IdentityProvider, email string) *model.IdentityProvider {
	if email == "" || !strings.Contains(email, "@") {
		return nil
	}
	parts := strings.Split(email, "@")
	emailDomain := strings.ToLower(parts[len(parts)-1])
	for i := range providers {
		for _, alias := range providers[i].Config.DomainAliases {
			if strings.ToLower(alias) == emailDomain {
				return &providers[i]
			}
		}
	}
	return nil
}

func fallbackNonPasswordProvider(providers []model.IdentityProvider) *model.IdentityProvider {
	for i := range providers {
		if providers[i].IDPType != model.UsernamePasswordIDPType {
			return &providers[i]
		}
	}
	// Fixed Compilation Bug: Returns a safe pointer reference instead of the root slice object
	if len(providers) > 0 {
		return &providers[0]
	}
	return nil
}

func (s *OAuthService) findUserProfile(ctx context.Context, tenantID uuid.UUID, provider *model.IdentityProvider, externalSub, email string, emailVerified bool) (*model.UserProfile, error) {
	slog.Debug("findUserProfile: starting profile search", "tenant_id", tenantID, "provider_partition_id", provider.PartitionID, "provider_id", provider.ID, "external_sub", externalSub, "email", email, "email_verified", emailVerified)

	// Pass 1: Direct lookup using the unique provider pair linkage: Query row matching provider ID and foreign subject index
	identity, err := s.storage.GetUserIdentityByProviderAndExternalID(ctx, tenantID, provider.PartitionID, provider.ID, externalSub)
	if err == nil && identity != nil {
		slog.Debug("findUserProfile: coupled identity found, resolving user profile", "user_profile_id", identity.UserProfileID)
		// Load the global parent profile using the verified identity context mapping pointer
		profile, err := s.storage.GetUserProfileByID(ctx, tenantID, provider.PartitionID, identity.UserProfileID)
		if err == nil && profile != nil {
			slog.Debug("findUserProfile: user profile resolved successfully via direct coupling", "user_id", profile.ID)
			return profile, nil
		}
		slog.Warn("findUserProfile: coupled identity exists but failed loading user profile", "err", err)
	} else {
		slog.Debug("findUserProfile: direct identity coupling not found, falling back to email", "err", err)
	}

	// VERIFIED EMAIL AUTOLINK FALLBACK
	if !emailVerified {
		slog.Warn("findUserProfile: email is unverified, blocking autolink and JIT provisioning")
		return nil, port.ErrExternalEmailNotVerified
	}

	if email != "" {
		// Pass 2: Fall back to checking existing profiles via verified email matching
		slog.Debug("findUserProfile: looking up profile by email", "partition_id", provider.PartitionID, "email", email)
		_, err := s.storage.FindProfileByEmail(ctx, tenantID, provider.PartitionID, email)
		if err != nil {
			slog.Debug("findUserProfile: profile not found by email", "partition_id", provider.PartitionID, "email", email, "err", err)
			if provider.Config.AutoProvisionUser {
				now := s.clock.Now()
				isEmailVerified := provider.Config.AutoVerifyEmail && emailVerified

				// Create a generic JIT user profile
				profile := &model.UserProfile{
					ID:                uuid.New(),
					TenantID:          tenantID,
					PartitionID:       provider.PartitionID,
					Email:             email,
					EmailVerified:     isEmailVerified,
					PreferredUsername: email,
					Name:              email,
					LifecycleState:    model.LifecycleActivated,
					CreatedAt:         now,
					UpdatedAt:         now,
				}

				slog.Debug("findUserProfile: JIT provisioning user profile", "user_id", profile.ID, "partition_id", provider.PartitionID, "email", email)
				if errSave := s.storage.SaveUserProfile(ctx, tenantID, provider.PartitionID, *profile); errSave != nil {
					slog.Error("findUserProfile: failed to JIT provision user profile", "err", errSave)
					return nil, fmt.Errorf("failed to JIT provision user profile in oauth_service: %w", errSave)
				}
			} else {
				slog.Warn("findUserProfile: JIT auto-provisioning is disabled for this provider")
				return nil, errors.New("user profile not found and auto-provisioning is disabled")
			}
		}
	}

	slog.Warn("findUserProfile: user profile resolution failed entirely")
	return nil, errors.New("user profile not found")
}
