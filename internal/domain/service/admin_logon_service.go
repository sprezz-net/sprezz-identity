package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// Compile-time assertion checking to guarantee strict primary port interface compliance
var _ port.AdminLogonUseCase = (*AdminLogonService)(nil)

// AdminLogonService orchestrates multi-tenant administrative federation loops.
type AdminLogonService struct {
	storage          port.Storage
	adminStorage     port.AdminStorage
	oauthService     port.AuthUseCase
	crypto           port.Crypto
	federationClient port.FederationClient // Unified platform network client interface contract
	federationLogin  port.FederatedLoginUseCase
	clock            port.Clock
	appEnv           string
	adminDomain      string
	event            port.Event
}

// NewAdminLogonService binds domain port contracts cleanly into a unified use-case worker.
func NewAdminLogonService(
	s port.Storage,
	as port.AdminStorage,
	auth port.AuthUseCase,
	c port.Crypto,
	fc port.FederationClient, // Bound directly to your driven network port interface
	fl port.FederatedLoginUseCase,
	cl port.Clock,
	appEnv string,
	adminDomain string,
) *AdminLogonService {
	return &AdminLogonService{
		storage:          s,
		adminStorage:     as,
		oauthService:     auth,
		crypto:           c,
		federationClient: fc,
		federationLogin:  fl,
		clock:            cl,
		appEnv:           appEnv,
		adminDomain:      adminDomain,
	}
}

// InitiateAdminLogon evaluates localized setup configuration fields and triggers automated DCR workflows if needed.
func (s *AdminLogonService) InitiateAdminLogon(ctx context.Context, localTenantID uuid.UUID, flowSessionID uuid.UUID, callbackURI string, targetAdminUI string) (*port.InitiateFederatedLoginResponse, error) {
	if _, err := ensureTenantActive(ctx, s.storage, localTenantID); err != nil {
		return nil, fmt.Errorf("admin_logon: %w", err)
	}

	adminOidcProvider, err := s.resolveAdminSSOProvider(ctx, localTenantID)
	if err != nil {
		return nil, err
	}

	// 1. On-Demand Automated DCR Trigger
	if adminOidcProvider.Config.ClientID == "" {
		if err := s.provisionViaSoftwareStatement(ctx, localTenantID, adminOidcProvider, callbackURI); err != nil {
			return nil, fmt.Errorf("admin_logon: dynamic platform client onboarding failed: %w", err)
		}
	}

	// 2. Metadata Discovery Hook: Hydrate execution targets dynamically via the network port if blank
	if adminOidcProvider.Config.AuthorizationEndpoint == "" || adminOidcProvider.Config.TokenEndpoint == "" || adminOidcProvider.Issuer == "" {
		metadata, err := s.federationClient.FetchOIDCDiscoveryMetadata(ctx, adminOidcProvider.Config.DiscoveryEndpoint)
		if err != nil {
			return nil, fmt.Errorf("admin_logon: upstream meta-discovery handshake failed: %w", err)
		}

		adminOidcProvider.Config.AuthorizationEndpoint = metadata.AuthorizationEndpoint
		adminOidcProvider.Config.TokenEndpoint = metadata.TokenEndpoint
		adminOidcProvider.Config.JwksURI = metadata.JwksURI
		adminOidcProvider.Config.EndSessionEndpoint = metadata.EndSessionEndpoint
		adminOidcProvider.Issuer = metadata.Issuer

		// Persist the discovered metadata permanently to the database so callbacks can load them
		err = s.adminStorage.CreateIdentityProvider(ctx, localTenantID, *adminOidcProvider)
		if err != nil {
			return nil, fmt.Errorf("admin_logon: failed persisting discovered admin sso metadata endpoints: %w", err)
		}
	}

	// Invoke core FederationService engine directly using standard models [1.14]
	return s.federationLogin.InitiateFederatedLogin(ctx, port.InitiateFederatedLoginCommand{
		TenantID:           localTenantID,
		IdentityProviderID: adminOidcProvider.ID,
		ClientID:           "admin_ui", // Hardcoded target administrative interface client ID anchor
		RequestedScopes:    []string{"openid", "profile", "email"},
		LocalCallbackURI:   callbackURI,
		FinalTargetURI:     targetAdminUI,
		FlowSessionID:      flowSessionID,
	})
}

// resolveAdminSSOProvider finds the provider the console signs in through. Provider aliases are unique per tenant, so
// the alias alone identifies it; the checks after the lookup make a damaged setup fail loudly instead of looping:
// it must be an OIDC provider, it must be enabled, and it must live in the fixed administrative partition, because
// the session that results is created there and the console's own guard looks for it there.
func (s *AdminLogonService) resolveAdminSSOProvider(ctx context.Context, tenantID uuid.UUID) (*model.IdentityProvider, error) {
	provider, err := s.storage.GetIdentityProviderByAlias(ctx, tenantID, model.AdminSSOAliasName)
	if err != nil {
		return nil, fmt.Errorf("admin_logon: the %s provider could not be loaded: %w", model.AdminSSOAliasName, err)
	}
	if provider == nil || provider.IDPType != model.OpenIDConnectIDPType {
		return nil, fmt.Errorf("admin_logon: %s is not an OIDC provider: %w", model.AdminSSOAliasName, port.ErrIdentityProviderNotFound)
	}
	if !provider.Enabled {
		return nil, fmt.Errorf("admin_logon: the %s provider is disabled: %w", model.AdminSSOAliasName, port.ErrIdentityProviderDisabled)
	}

	adminPartition, err := s.storage.GetPartitionByAlias(ctx, tenantID, model.AdminPartitionAliasName)
	if err != nil {
		return nil, fmt.Errorf("admin_logon: administrative partition unresolvable: %w", err)
	}
	if provider.PartitionID != adminPartition.ID {
		return nil, fmt.Errorf("admin_logon: the %s provider must live in the %s partition: %w", model.AdminSSOAliasName, model.AdminPartitionAliasName, port.ErrInvalidRequest)
	}
	return provider, nil
}

// WithEvent gives the service the place where console sign-offs are published. Without one nothing is.
func (s *AdminLogonService) WithEvent(e port.Event) *AdminLogonService {
	s.event = e
	return s
}

// EndAdminSession signs the console user out: the session at the identity provider is asked for first (its URL is built
// from the tokens stored under the console session, which are forgotten from there on), then the console session is ended,
// and the sign-off is published. Signing out only reduces access, so an inactive tenant can still do it: no tenant gate here.
//
// The provider's own front-channel call is a frame and is never sent on, or it would loop through the provider's logout.
// A failure of either step is returned together with the URL, because the person is sent on whatever happened: the caller
// logs the error. A console session that could not be ended is published as a failed sign-off.
func (s *AdminLogonService) EndAdminSession(ctx context.Context, cmd port.AdminLogoutCommand) (string, error) {
	var target string
	var providerErr error
	if !cmd.FrontChannel {
		target, providerErr = s.providerLogoutURL(ctx, cmd)
	}
	endErr := s.storage.DeleteSSOSession(ctx, cmd.TenantID, cmd.SessionID)
	s.auditConsoleSignOff(ctx, cmd, endErr == nil)
	if endErr != nil {
		endErr = fmt.Errorf("admin_logon: failed to end the console session: %w", endErr)
	}
	return target, errors.Join(providerErr, endErr)
}

// auditConsoleSignOff publishes a console sign-off. The tenant is looked up for its domain only: an inactive or missing one
// still gets its event, by id.
func (s *AdminLogonService) auditConsoleSignOff(ctx context.Context, cmd port.AdminLogoutCommand, ended bool) {
	if s.event == nil {
		return
	}
	via := signOffViaConsole
	if cmd.FrontChannel {
		via = signOffViaFrontChannel
	}
	tenant, err := s.storage.ResolveTenantByUUID(ctx, cmd.TenantID)
	if err != nil {
		tenant = nil
	}
	port.PublishAudit(ctx, s.event, signOff{
		tenant: tenant, tenantID: cmd.TenantID, subject: cmd.UserProfileID.String(), sessionID: cmd.SessionID.String(),
		via: via, ended: ended,
	}.event())
}

// providerLogoutURL builds the URL that ends the session at the identity provider the console signed in through.
//
// The console's own sign-out only ends its own session. The provider keeps the session it created when the user
// signed in there, and it signs the browser straight back in the next time the console starts a sign-in (silent SSO),
// so without this the user stays signed in after clicking sign out. The provider's end_session_endpoint ends its
// session (and, through its front-channel logout, those of the applications that share it) and sends the browser back.
func (s *AdminLogonService) providerLogoutURL(ctx context.Context, cmd port.AdminLogoutCommand) (string, error) {
	// Signing out only reduces access, so an inactive tenant can still do it: no tenant gate here.
	federated, err := s.storage.GetFederatedSessionByLocalSessionID(ctx, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String())
	if errors.Is(err, port.ErrSessionNotFound) {
		return "", nil // nothing was stored for this session: the console was entered another way
	}
	if err != nil {
		return "", fmt.Errorf("admin_logon: could not read the upstream session: %w", err)
	}
	if federated == nil {
		return "", nil
	}

	// The stored tokens have done their job once the user signs out, whatever the outcome below: the local session is
	// revoked in the same request, so no retry can use them again, and an ID token must not outlive its purpose. They
	// are therefore forgotten on every path from here on, after the URL is built because it needs them.
	target, err := s.endSessionURL(ctx, cmd, federated)
	if delErr := s.storage.DeleteFederatedSession(ctx, cmd.TenantID, cmd.PartitionID, cmd.SessionID.String()); delErr != nil {
		slog.Error("admin_logon: failed to forget the upstream session", "session_id", cmd.SessionID, "err", delErr)
	}
	return target, err
}

// endSessionURL builds the provider's end-session URL for a stored upstream session. It returns an empty URL when
// there is nothing to end at the provider: single logout is off, or no endpoint or ID token is known.
func (s *AdminLogonService) endSessionURL(ctx context.Context, cmd port.AdminLogoutCommand, federated *model.FederatedSession) (string, error) {
	provider, err := s.storage.GetIdentityProviderByUUID(ctx, cmd.TenantID, federated.IdentityProviderID)
	if err != nil {
		return "", fmt.Errorf("admin_logon: the provider of the session could not be loaded: %w", err)
	}
	if provider == nil {
		return "", fmt.Errorf("admin_logon: the provider of the session could not be loaded: %w", port.ErrIdentityProviderNotFound)
	}
	if !provider.Config.SLOEnabled || provider.Config.EndSessionEndpoint == "" || federated.UpstreamIDToken == "" {
		return "", nil
	}

	endpoint, err := s.parseEndSessionEndpoint(provider.Config.EndSessionEndpoint)
	if err != nil {
		return "", err
	}

	query := endpoint.Query()
	query.Set("id_token_hint", federated.UpstreamIDToken)
	if cmd.PostLogoutURI != "" {
		query.Set("post_logout_redirect_uri", cmd.PostLogoutURI)
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

// parseEndSessionEndpoint accepts only an absolute https URL; plain http is allowed in the local environment alone,
// because the browser carries the ID token to this address.
func (s *AdminLogonService) parseEndSessionEndpoint(raw string) (*url.URL, error) {
	endpoint, err := url.Parse(raw)
	schemeAllowed := err == nil && (endpoint.Scheme == model.SchemeHttps || (endpoint.Scheme == model.SchemeHttp && s.appEnv == "local"))
	if !schemeAllowed || endpoint.Host == "" {
		return nil, fmt.Errorf("admin_logon: the end-session endpoint of the provider is not a usable URL: %w", port.ErrInvalidRequest)
	}
	return endpoint, nil
}

// provisionViaSoftwareStatement generates short-lived platform tokens and executes direct DCR on-demand registrations.
func (s *AdminLogonService) provisionViaSoftwareStatement(ctx context.Context, localTenantID uuid.UUID, idp *model.IdentityProvider, callbackURI string) error {
	adminTenant, err := s.storage.ResolveTenantByDomain(ctx, s.adminDomain)
	if err != nil {
		return fmt.Errorf("failed resolving baseline platform control domain context: %w", err)
	}

	scheme := model.SchemeHttps
	if s.appEnv == "local" {
		scheme = model.SchemeHttp
	}
	centralAdminIssuer := scheme + "://" + s.adminDomain

	now := s.clock.Now()

	statementClaims := model.SoftwareStatementClaims{
		SoftwareID:   model.AdminUIProfileName + ";" + model.ConsoleGroupName(localTenantID),
		ClientName:   fmt.Sprintf("Sprezz Admin Client [%s]", localTenantID.String()),
		RedirectURIs: []string{callbackURI},
		Scopes:       []string{"openid", "profile", "email"},
	}

	signedStatementToken, err := s.crypto.SignSoftwareStatement(ctx, s.adminDomain, centralAdminIssuer, statementClaims, now, now.Add(5*time.Minute), now)
	if err != nil {
		return fmt.Errorf("failed minting software statement assertion via crypto port: %w", err)
	}

	payload := model.DynamicRegistrationPayload{
		ApplicationName:         fmt.Sprintf("Administrative UI Client for Tenant Partition: %s", localTenantID.String()),
		TokenEndpointAuthMethod: model.AuthMethodNone,
		GrantTypes:              []model.GrantType{model.GrantTypeAuthorizationCode, model.GrantTypeRefreshToken},
		ResponseTypes:           []model.ResponseType{model.ResponseTypeCode},
		AllowedScopes:           "openid profile email",
		RedirectURIs:            []string{callbackURI},
		SoftwareStatement:       signedStatementToken,
	}

	registeredApp, plaintextSecret, err := s.oauthService.RegisterDynamicApplication(ctx, adminTenant.ID, payload)
	if err != nil {
		return fmt.Errorf("central registration endpoint rejected statement validation assertions: %w", err)
	}

	idp.Config.ClientID = registeredApp.ClientID
	idp.Config.ClientSecret = plaintextSecret
	idp.UpdatedAt = now

	err = s.adminStorage.CreateIdentityProvider(ctx, localTenantID, *idp)
	if err != nil {
		return fmt.Errorf("failed modifying provider records inside administrative metadata store: %w", err)
	}
	return nil
}
