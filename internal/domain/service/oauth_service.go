package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// TODO: Clean up port interfaces with just those methods used
// Reduce code complexity
// Optimize single database round trip
// Use a port for the route paths

var strictScopeSyntaxFilter = regexp.MustCompile(`^[a-zA-Z0-9_\-\.\s]+$`)

type mintTokensCommand struct {
	PartitionAlias        string
	ClientID              string
	Subject               string
	SessionID             string
	Scopes                []string
	IdentityProviderID    uuid.UUID
	IdentityProviderAlias string
	ACR                   string
	AMR                   []string
	Confirmation          *model.Confirmation
	ExistingTokenFamilyID string
	OverrideAudiences     []string
	IsMachineToMachine    bool
	// User is the person the tokens are for, read and gated by the grant (userOfGrant) before anything is minted: minting does not read
	// the user again, and it refuses a command for a person that does not bring one. It is nil for a machine.
	User *model.UserProfile
	// Grant is the grant that asks for the tokens, for the event of their issuance.
	Grant model.GrantType
	// AuditExtra is what the event of a grant adds to what every grant says (the issuer of an exchanged token, say).
	AuditExtra         map[string]string
	Application        *model.Application
	ApplicationProfile *model.ApplicationProfile
	ApplicationGroup   *model.ApplicationGroup
}

type OAuthService struct {
	storage    port.Storage
	crypto     port.Crypto
	event      port.Event
	notifier   port.LogoutNotifier
	clock      port.Clock
	ssoUseCase port.SSOSessionUseCase
	validator  *OAuthValidatorService
}

func NewOAuthService(
	s port.Storage,
	c port.Crypto,
	e port.Event,
	n port.LogoutNotifier,
	cl port.Clock,
	sso port.SSOSessionUseCase,
	v *OAuthValidatorService,
) *OAuthService {
	return &OAuthService{
		storage:    s,
		crypto:     c,
		event:      e,
		notifier:   n,
		clock:      cl,
		ssoUseCase: sso,
		validator:  v,
	}
}

func (s *OAuthService) ProcessDiscoveryMetadata(ctx context.Context, tenantID uuid.UUID, isOIDC bool) (*port.DiscoveryResponse, error) {
	tenant, err := ensureTenantActive(ctx, s.storage, tenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: tenant unresolvable: %w", err)
	}

	scopesSupported := tenant.Config.PredefinedScopes
	if len(scopesSupported) == 0 {
		scopesSupported = []string{"openid", "profile", "email", "offline_access"}
	}

	acrValues := make([]string, 0, len(tenant.Config.ACRToLevels))
	for acr := range tenant.Config.ACRToLevels {
		acrValues = append(acrValues, acr)
	}
	sort.Strings(acrValues)

	issuer := tenant.GetBaseURI()
	res := &port.DiscoveryResponse{
		Issuer:                             issuer,
		JWKSURI:                            issuer + "/.well-known/jwks.json",
		AuthorizationEndpoint:              issuer + "/oauth/authorize",
		TokenEndpoint:                      issuer + "/oauth/token",
		RegistrationEndpoint:               issuer + "/oauth/register",
		IntrospectionEndpoint:              issuer + "/oauth/introspect",
		RevocationEndpoint:                 issuer + "/oauth/revoke",
		PushedAuthorizationRequestEndpoint: issuer + "/oauth/par",
		AuthorizationResponseIssParameterSupported: true,
		ResponseTypesSupported:                     []string{"code"},
		ResponseModesSupported:                     []string{"query", "form_post"},
		GrantTypesSupported:                        []string{"authorization_code", "client_credentials", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"},
		ScopesSupported:                            scopesSupported,
		ACRValuesSupported:                         acrValues,
		TokenEndpointAuthMethodsSupported:          []string{"client_secret_basic", "client_secret_post", "none"},
		RevocationEndpointAuthMethodsSupported:     []string{"client_secret_basic", "client_secret_post", "none"},
		IntrospectionEndpointAuthMethodsSupported:  []string{"client_secret_basic", "client_secret_post"},
		DPoPSigningAlgValuesSupported:              model.SignatureAlgorithmNames(model.SupportedSignatureAlgorithms()),
		CodeChallengeMethodsSupported:              []string{"S256"},
		RequestURIParameterSupported:               false,
		RequirePushedAuthorizationRequests:         false,
	}

	if isOIDC {
		res.UserInfoEndpoint = issuer + "/oauth/userinfo"
		res.EndSessionEndpoint = issuer + "/oauth/logout"
		res.FrontChannelLogoutSupported = true
		res.FrontChannelLogoutSessionSupported = true
		res.ClaimsSupported = []string{"sub", "name", "preferred_username", "email", "email_verified", "tid", "pid"}
		res.IDTokenSigningAlgValuesSupported = model.SignatureAlgorithmNames(model.SupportedSignatureAlgorithms())
		res.SubjectTypesSupported = []string{"public"}
	}

	return res, nil
}

func (s *OAuthService) ProcessJWKSetRetrieval(ctx context.Context, tenantID uuid.UUID, host string, scheme string) (map[string]any, error) {
	if _, err := ensureTenantActive(ctx, s.storage, tenantID); err != nil {
		return nil, fmt.Errorf("oauth_service: tenant unavailable: %w", err)
	}

	jwkSet, err := s.crypto.JWKSForTenant(ctx, host, scheme)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: failed resolving keyset footprint: %w", err)
	}

	return map[string]any{
		"keys": jwkSet,
	}, nil
}

// ProcessTokenIntrospection completely encapsulates the RFC 7662 token analysis pipeline,
// enforcing strict client profile verification, validating signatures, and checking active blacklist tables.
func (s *OAuthService) ProcessTokenIntrospection(ctx context.Context, cmd port.IntrospectTokenCommand) (*model.IntrospectionResponse, error) {
	// Enforce strict confidential client authentication gating per RFC 7662 Section 2
	if !cmd.IsClientAuthenticated {
		s.auditIntrospectionRefused(ctx, cmd, reasonClientNotAuth)
		return nil, fmt.Errorf("%w: %w: introspection requests mandate client authentication", port.ErrInvalidClient, port.ErrClientNotAuthentic)
	}

	// Introspection tells what a token grants and to whom it was issued, so it is for the resource servers, which keep a secret. A
	// public client proves nothing by being itself, and the perimeter calls it authenticated all the same.
	if cmd.ClientAuthMethod == "" || cmd.ClientAuthMethod == string(model.AuthMethodNone) {
		s.auditIntrospectionRefused(ctx, cmd, reasonPublicClient)
		return nil, fmt.Errorf("%w: %w: introspection is for clients that authenticate with a secret", port.ErrInvalidClient, port.ErrClientNotAuthentic)
	}

	if cmd.TargetTokenString == "" {
		s.auditIntrospectionRefused(ctx, cmd, reasonMissingToken)
		return nil, fmt.Errorf("%w: missing mandatory token parameter", port.ErrInvalidRequest)
	}

	response, cause, err := s.introspect(ctx, cmd.TenantID, cmd.ClientID, cmd.TargetTokenString)
	if err != nil {
		// Not an answer and not a refusal: the server could not tell. Nothing is published as a refusal or counted as an answer.
		slog.Error("introspection: could not tell whether the token is active", "err", err)
		return nil, fmt.Errorf("%w: %w", port.ErrTemporarilyUnavailable, err)
	}
	if cause == causeCrossTenant {
		// A token of another tenant is not an ordinary inactive token: somebody is asking this tenant about it.
		s.auditIntrospectionRefused(ctx, cmd, string(causeCrossTenant))
	}
	if cause == causeNotForClient {
		// A client asks about a token that is not its own and does not name it: a resource server that was not given this one.
		s.auditIntrospectionRefused(ctx, cmd, string(causeNotForClient))
	}
	s.auditIntrospectionAnswered(ctx, cmd, response.Active)
	return response, nil
}

// Introspection: Verifies token validity and extracts authorization properties for downstream resource servers
func (s *OAuthService) IntrospectToken(ctx context.Context, tenantID uuid.UUID, clientID string, tokenStr string) (*model.IntrospectionResponse, error) {
	return s.executeTokenIntrospection(ctx, tenantID, clientID, tokenStr)
}

// inactiveCause says why a token is not active, for the events of the calls that refuse it. The answer to the client is the
// same for all of them (active: false), so that it does not tell which; the trail does.
type inactiveCause string

const (
	causeActive         inactiveCause = ""
	causeInvalid        inactiveCause = "invalid_or_expired"
	causeCrossTenant    inactiveCause = "cross_tenant"
	causeTenantInactive inactiveCause = "tenant_inactive"
	causeRevoked        inactiveCause = "revoked"
	causeNotForClient   inactiveCause = "not_for_client"
)

// executeTokenIntrospection centralizes token validation and formats spec-compliant responses. An error is a failure of the server:
// the token is not said to be active or inactive.
func (s *OAuthService) executeTokenIntrospection(ctx context.Context, expectedTenantID uuid.UUID, callerClientID, tokenStr string) (*model.IntrospectionResponse, error) {
	response, _, err := s.introspect(ctx, expectedTenantID, callerClientID, tokenStr)
	return response, err
}

// introspect is executeTokenIntrospection that also says why a token is inactive. A token whose user may no longer sign in is
// inactive: blocking, deactivating or deleting a user ends the access tokens now, and not when they expire. What the server could
// not find out (the revocation list, the tenant or the user could not be read) is an error and never an answer, so a fault of the
// storage does not make a token active or inactive.
func (s *OAuthService) introspect(ctx context.Context, expectedTenantID uuid.UUID, callerClientID, tokenStr string) (*model.IntrospectionResponse, inactiveCause, error) {
	response, cause, err := s.introspectToken(ctx, expectedTenantID, tokenStr)
	if err != nil || !response.Active {
		return response, cause, err
	}
	// Before anything is read for the user: a client is told about the tokens that are its own or that name it, and about no other.
	if !tokenIsForClient(response, callerClientID) {
		return &model.IntrospectionResponse{Active: false}, causeNotForClient, nil
	}
	cause, err = s.gateTokenUser(ctx, expectedTenantID, response)
	if err != nil {
		return nil, causeActive, err
	}
	if cause != causeActive {
		return &model.IntrospectionResponse{Active: false}, cause, nil
	}
	return response, causeActive, nil
}

// introspectToken is introspect without the gate on the user: the signature and lifetime, the tenant, and the revocation list.
func (s *OAuthService) introspectToken(ctx context.Context, expectedTenantID uuid.UUID, tokenStr string) (*model.IntrospectionResponse, inactiveCause, error) {
	inactive := &model.IntrospectionResponse{Active: false}

	// 1. Cryptographically verify signatures and temporal bounds via the crypto adapter port
	claims, err := s.crypto.VerifyToken(tokenStr)
	if err != nil {
		// Signature is broken or token is expired -> cleanly return active: false per RFC 7662
		return inactive, causeInvalid, nil
	}

	// 2. STRICT CROSS-TENANT ISOLATION CHECK (§8.1)
	// Extract the tenant UUID string embedded inside the stateless token payload
	tidStr, _ := claims["tid"].(string)
	tokenTenantUUID, err := uuid.Parse(tidStr)

	// If the token contains a mismatched tenant ID, treat it as completely inactive
	if err != nil || tokenTenantUUID != expectedTenantID {
		slog.Error("Security Alert: Cross-tenant token introspection attempt blocked",
			"expected_tenant", expectedTenantID,
			"token_tenant", tidStr)
		return inactive, causeCrossTenant, nil
	}

	if cause, err := s.checkTenantAndRevocation(ctx, expectedTenantID, claims); err != nil || cause != causeActive {
		return inactive, cause, err
	}

	return introspectionOf(claims), causeActive, nil
}

// checkTenantAndRevocation says whether the tenant of a token is still active and the token is not on the revocation list. A failure
// to read either is returned as an error: it is not a reason to call the token revoked, and even less a reason to call it good.
func (s *OAuthService) checkTenantAndRevocation(ctx context.Context, tenantID uuid.UUID, claims map[string]any) (inactiveCause, error) {
	// A token of a deactivated tenant is no longer active, even though its signature and lifetime are still valid.
	if _, err := ensureTenantActive(ctx, s.storage, tenantID); err != nil {
		if errors.Is(err, port.ErrTenantInactive) || errors.Is(err, port.ErrTenantNotFound) {
			return causeTenantInactive, nil
		}
		return causeActive, fmt.Errorf("oauth_service: could not read the tenant of the token: %w", err)
	}

	// 3. FIXED-WINDOW BLACKLIST LOOKUP: Interrogate the repository to verify if the token was revoked
	if tokenID, _ := claims["jti"].(string); tokenID != "" {
		revoked, err := s.storage.IsTokenRevoked(ctx, tokenID)
		if err != nil {
			return causeActive, fmt.Errorf("oauth_service: could not read the revocation list: %w", err)
		}
		if revoked {
			return causeRevoked, nil
		}
	}
	return causeActive, nil
}

// introspectionOf extracts and maps parameters type-safely from the verified claims onto pure domain primitives.
func introspectionOf(claims map[string]any) *model.IntrospectionResponse {
	scope, _ := claims["scope"].(string)
	tokenClientID, _ := claims["client_id"].(string)
	if tokenClientID == "" {
		tokenClientID, _ = claims["azp"].(string)
	}
	sub, _ := claims["sub"].(string)
	iss, _ := claims["iss"].(string)
	tid, _ := claims["tid"].(string)
	pid, _ := claims["pid"].(string)
	expVal, _ := claims["exp"].(int64)
	iatVal, _ := claims["iat"].(int64)

	// Handle standard RFC 8705 Proof-of-Possession thumbprint mappings
	var cnf *model.Confirmation
	tokenType := model.TokenSchemeBearer
	if cnfVal, ok := claims["cnf"].(map[string]any); ok {
		if jktVal, ok := cnfVal["jkt"].(string); ok {
			cnf = &model.Confirmation{JKT: jktVal}
			tokenType = model.TokenSchemeDPoP
		}
	}

	return &model.IntrospectionResponse{
		Active:         true,
		Scope:          scope,
		ClientID:       tokenClientID,
		Subject:        sub,
		ExpiresAt:      expVal,
		IssuedAt:       iatVal,
		Issuer:         iss,
		TokenType:      tokenType,
		TenantID:       tid,
		PartitionAlias: pid,
		Confirmation:   cnf,
		Audience:       audienceOf(claims["aud"]),
	}
}

// ProcessUserInfoRequest completely orchestrates specification-driven OIDC UserInfo evaluations,
// verifying token activity, performing sender-constrained DPoP proofs, and filtering claims down to authorized scopes.
func (s *OAuthService) processUserInfoRequest(ctx context.Context, cmd port.UserInfoRequestCommand) (*model.OIDCTokenClaims, error) {
	if cmd.AuthorizationHeader == "" {
		return nil, refuseUserInfo(userInfoNoCredentials, "", "", "", fmt.Errorf("%w: missing authorization header credentials", port.ErrInvalidGrant))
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
		return nil, refuseUserInfo(userInfoUnsupportedScheme, "", "", "", fmt.Errorf("%w: unsupported token authorization scheme", port.ErrInvalidGrant))
	}

	if tokenStr == "" {
		return nil, refuseUserInfo(userInfoNoCredentials, "empty_token", "", "", fmt.Errorf("%w: empty token payload context", port.ErrInvalidGrant))
	}

	// 1. Evaluate token activity state and real-time blacklists
	introspection, cause, err := s.introspectToken(ctx, cmd.TenantID, tokenStr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrTemporarilyUnavailable, err)
	}
	if !introspection.Active {
		return nil, refuseUserInfo(userInfoTokenInactive, string(cause), "", "", fmt.Errorf("%w: target authorization token is inactive or revoked", port.ErrInvalidGrant))
	}

	// 2. Sender-constrained tokens (RFC 9449): a token bound to a key is honoured only with a proof of that key
	if err := s.checkDPoPAtResource(ctx, cmd, introspection, tokenStr, isDPoPHeaderProvided); err != nil {
		return nil, s.auditDPoPRefusal(ctx, cmd.TenantID, "", err)
	}

	// 3. Resolve user identity profile from isolated multi-tenant partition bounds
	parsedSubjectUUID, err := uuid.Parse(introspection.Subject)
	if err != nil {
		return nil, refuseUserInfo(userInfoSubjectInvalid, "", introspection.ClientID, introspection.Subject, fmt.Errorf("%w: token subject field is malformed", port.ErrInvalidGrant))
	}

	// The user is read once: it is the gate (blocked, deactivated and deleted users get nothing) and the source of the claims.
	userProfile, err := s.gatedUser(ctx, cmd.TenantID, introspection.PartitionAlias, parsedSubjectUUID)
	switch {
	case errors.Is(err, errUserGone):
		return nil, refuseUserInfo(userInfoUserNotFound, "", introspection.ClientID, introspection.Subject, fmt.Errorf("%w: target user record missing from context partition", port.ErrInvalidGrant))
	case errors.Is(err, errUserNotAllowed):
		return nil, refuseUserInfo(userInfoUserNotAllowed, string(causeUserNotAllowed), introspection.ClientID, introspection.Subject, fmt.Errorf("%w: the user of the token may not sign in", port.ErrInvalidGrant))
	case err != nil:
		return nil, fmt.Errorf("%w: %w", port.ErrTemporarilyUnavailable, err)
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

	s.auditUserInfoAnswered(ctx, cmd.TenantID, introspection.ClientID)
	return &userInfoClaims, nil
}
