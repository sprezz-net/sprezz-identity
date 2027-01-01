package service

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"time"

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

// ProcessTokenRevocation completely encapsulates the RFC 7009 token invalidation pipeline,
// verifying client ownership, parsing structural token identifiers, and blacklisting active states.
func (s *OAuthService) ProcessTokenRevocation(ctx context.Context, cmd port.RevokeTokenCommand) error {
	if cmd.TokenString == "" {
		return fmt.Errorf("%w: missing mandatory token parameter", port.ErrInvalidRequest)
	}

	// 1. Extract revocation parameter vectors securely via our decoupled port helper
	tokenID, tokenClientID, err := s.crypto.ExtractUnverifiedRevocationMetadata(cmd.TokenString)
	if err != nil {
		return nil // Spec Compliance RFC 7009: Return success if the token structure is completely unparseable
	}

	if tokenID == "" {
		return nil
	}

	// 2. Spec Compliance Section 2.1: Enforce client ownership boundaries
	if tokenClientID != "" && tokenClientID != cmd.ClientID {
		return fmt.Errorf("%w: client ownership validation mismatch", port.ErrInvalidClient)
	}

	// 3. Delegate directly down to the storage repository driver to blacklist the token ID
	return s.storage.RevokeToken(ctx, tokenID, s.clock.Now().Add(24*time.Hour))
}

// ProcessTokenIntrospection completely encapsulates the RFC 7662 token analysis pipeline,
// enforcing strict client profile verification, validating signatures, and checking active blacklist tables.
func (s *OAuthService) ProcessTokenIntrospection(ctx context.Context, cmd port.IntrospectTokenCommand) (*model.IntrospectionResponse, error) {
	// Enforce strict confidential client authentication gating per RFC 7662 Section 2
	if !cmd.IsClientAuthenticated {
		return nil, fmt.Errorf("%w: introspection requests mandate client authentication", port.ErrInvalidClient)
	}

	if cmd.TargetTokenString == "" {
		return nil, fmt.Errorf("%w: missing mandatory token parameter", port.ErrInvalidRequest)
	}

	return s.executeTokenIntrospection(ctx, cmd.TenantID, cmd.TargetTokenString)
}

// Introspection: Verifies token validity and extracts authorization properties for downstream resource servers
func (s *OAuthService) IntrospectToken(ctx context.Context, tenantID uuid.UUID, clientID string, tokenStr string) (*model.IntrospectionResponse, error) {
	return s.executeTokenIntrospection(ctx, tenantID, tokenStr)
}

// executeTokenIntrospection centralizes token validation and formats spec-compliant responses.
func (s *OAuthService) executeTokenIntrospection(ctx context.Context, expectedTenantID uuid.UUID, tokenStr string) (*model.IntrospectionResponse, error) {
	// 1. Cryptographically verify signatures and temporal bounds via the crypto adapter port
	claims, err := s.crypto.VerifyToken(tokenStr)
	if err != nil {
		// Signature is broken or token is expired -> cleanly return active: false per RFC 7662
		return &model.IntrospectionResponse{Active: false}, nil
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
		return &model.IntrospectionResponse{Active: false}, nil
	}

	// A token of a deactivated tenant is no longer active, even though its signature and lifetime are still valid.
	if _, err := ensureTenantActive(ctx, s.storage, expectedTenantID); err != nil {
		return &model.IntrospectionResponse{Active: false}, nil
	}

	tokenID, _ := claims["jti"].(string)

	// 3. FIXED-WINDOW BLACKLIST LOOKUP: Interrogate the repository to verify if the token was revoked
	if tokenID != "" {
		revoked, err := s.storage.IsTokenRevoked(ctx, tokenID)
		if err == nil && revoked {
			return &model.IntrospectionResponse{Active: false}, nil
		}
	}

	// 4. Extract and map parameters type-safely onto pure domain primitives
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

	// 5. Handle standard RFC 8705 Proof-of-Possession thumbprint mappings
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
	}, nil
}

// RevokeToken extracts tracking identifiers from a token string unverified and registers them in the revocation blacklist
func (s *OAuthService) RevokeToken(ctx context.Context, tenantID uuid.UUID, clientID string, tokenStr string) error {
	// Routed unverified token metadata extraction across decoupled port interface specifications
	tokenID, _, err := s.crypto.ExtractUnverifiedRevocationMetadata(tokenStr)
	if err != nil || tokenID == "" {
		return nil // Graceful exit on completely unparseable string inputs or missing JTIs
	}

	return s.storage.RevokeToken(ctx, tokenID, s.clock.Now().Add(24*time.Hour))
}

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
		return nil, s.auditDPoPRefusal(ctx, cmd.TenantID, "", err)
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
