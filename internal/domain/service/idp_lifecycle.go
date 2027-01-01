package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// CreateIdentityProvider validates and creates a provider. It is always created as a normal provider: the system
// flag is only ever set by the bootstrap.
func (s *IdentityProviderService) CreateIdentityProvider(ctx context.Context, cmd port.CreateIdentityProviderCommand) (*model.IdentityProvider, error) {
	tenant, err := authorizeTenantActor(ctx, s.storage, cmd.Actor, cmd.TenantID)
	if err != nil {
		return nil, err
	}
	tenantID, provider := cmd.TenantID, cmd.Provider
	provider.Alias = strings.TrimSpace(provider.Alias)
	provider.Config = withConfigDefaults(provider.IDPType, provider.Config)

	if verr := s.refreshDiscovery(ctx, &provider); verr != nil {
		return nil, verr
	}
	if verr := validateNewIdentityProvider(provider); verr.HasErrors() {
		return nil, verr
	}
	provider.ID = uuid.New()
	if err := s.ensureUniqueProvider(ctx, tenantID, provider); err != nil {
		return nil, err
	}

	provider.IsSystem = false
	// A new provider is a new way in: it is written with its event, so it is not there without the record.
	change := idpChange(model.IdentityProviderCreatedEvent, tenant, cmd.Actor, provider)
	change.details["enabled"], change.details["discovery_endpoint"] = flag(provider.Enabled), provider.Config.DiscoveryEndpoint
	change.details["client_id"], change.details["issuer"] = provider.Config.ClientID, provider.Issuer
	if err := s.recordProvider(ctx, change, true, func(svc *IdentityProviderService) error {
		return svc.saveProvider(ctx, tenantID, provider)
	}); err != nil {
		return nil, err
	}
	return &provider, nil
}

// CreateSystemIdentityProvider creates a provider the platform depends on, such as the admin console's
// 'admin-sso'. It is used only by the tenant bootstrap paths and is deliberately not part of the admin use case
// port, so the admin UI can never create a system provider.
func (s *IdentityProviderService) CreateSystemIdentityProvider(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) (*model.IdentityProvider, error) {
	provider.Config = withConfigDefaults(provider.IDPType, provider.Config)
	if verr := validateNewIdentityProvider(provider); verr.HasErrors() {
		return nil, verr
	}
	provider.ID = uuid.New()
	provider.IsSystem = true
	if err := s.saveProvider(ctx, tenantID, provider); err != nil {
		return nil, err
	}
	return &provider, nil
}

// UpdateIdentityProvider replaces a provider with a complete new definition. The alias, type and partition are the
// storage conflict key, so they are taken from the stored provider; changing them would create a second provider
// instead of editing this one. Page edits use PatchIdentityProvider, which also keeps unseen configuration.
func (s *IdentityProviderService) UpdateIdentityProvider(ctx context.Context, cmd port.UpdateIdentityProviderCommand) (*model.IdentityProvider, error) {
	tenant, err := authorizeTenantActor(ctx, s.storage, cmd.Actor, cmd.TenantID)
	if err != nil {
		return nil, err
	}
	tenantID, provider := cmd.TenantID, cmd.Provider
	existing, err := s.storage.GetIdentityProviderByUUID(ctx, tenantID, provider.ID)
	if err != nil {
		return nil, fmt.Errorf("failed locating identity provider: %w", err)
	}
	if existing.IsSystem {
		return nil, port.ErrSystemManaged
	}

	provider.Alias, provider.IDPType, provider.PartitionID = existing.Alias, existing.IDPType, existing.PartitionID
	provider.IsSystem = false
	provider.Config = withConfigDefaults(provider.IDPType, provider.Config)

	if verr := validateIdentityProvider(provider); verr.HasErrors() {
		return nil, verr
	}
	if err := s.recordSave(ctx, tenant, cmd.Actor, *existing, provider); err != nil {
		return nil, err
	}
	return &provider, nil
}

// recordSave saves a provider that already passed validation and records the change: in the transaction with it when it touches what
// decides who can sign in (see idpStrictAttributes), after it otherwise. A save that changes nothing is saved and not recorded.
func (s *IdentityProviderService) recordSave(ctx context.Context, tenant *model.Tenant, actor port.AdminActor, before, after model.IdentityProvider) error {
	change := idpChange(model.IdentityProviderUpdatedEvent, tenant, actor, after)
	change.changes = idpChanges(before, after)
	save := func(svc *IdentityProviderService) error { return svc.saveProvider(ctx, tenant.ID, after) }
	if len(change.changes) == 0 {
		return save(s)
	}
	return s.recordProvider(ctx, change, touches(change.changes, idpStrictAttributes...), save)
}

// DescribeIdentityProviderDeletion reports what removing a provider would do, for the delete dialog.
func (s *IdentityProviderService) DescribeIdentityProviderDeletion(ctx context.Context, tenantID, idpID uuid.UUID) (port.IdentityProviderDeletion, error) {
	usage, err := s.GetIdentityProviderUsage(ctx, tenantID)
	if err != nil {
		return port.IdentityProviderDeletion{}, err
	}
	entry := usage[idpID]
	return port.IdentityProviderDeletion{LinkedUsers: entry.LinkedUsers, GroupNames: entry.GroupNames}, nil
}

// DeleteIdentityProvider removes a provider. System providers and providers that application groups still allow
// cannot be deleted; users linked to the provider lose that link.
func (s *IdentityProviderService) DeleteIdentityProvider(ctx context.Context, cmd port.DeleteIdentityProviderCommand) error {
	tenant, err := authorizeTenantActor(ctx, s.storage, cmd.Actor, cmd.TenantID)
	if err != nil {
		return err
	}
	tenantID, idpID := cmd.TenantID, cmd.ID
	existing, err := s.storage.GetIdentityProviderByUUID(ctx, tenantID, idpID)
	if err != nil {
		return fmt.Errorf("failed locating identity provider for removal: %w", err)
	}
	if existing.IsSystem {
		return port.ErrSystemManaged
	}

	deletion, err := s.DescribeIdentityProviderDeletion(ctx, tenantID, idpID)
	if err != nil {
		return err
	}
	if len(deletion.GroupNames) > 0 {
		return fmt.Errorf("provider is allowed by %d application group(s): %w", len(deletion.GroupNames), port.ErrInUse)
	}

	// The storage layer repeats the group check through the foreign key, which covers a concurrent change. What the users were granted
	// through the provider goes with it, in the same transaction as the record: a refresh token that names a provider that is gone
	// would go on working, and nothing could say where it came from.
	change := idpChange(model.IdentityProviderDeletedEvent, tenant, cmd.Actor, *existing)
	change.severity = model.AuditSeverityWarning
	change.details["linked_users"] = fmt.Sprint(deletion.LinkedUsers)
	return s.recordProvider(ctx, change, true, func(svc *IdentityProviderService) error {
		if err := svc.storage.RevokeIdentityProviderGrants(ctx, tenantID, idpID); err != nil {
			return fmt.Errorf("failed ending the grants of the provider: %w", err)
		}
		return svc.adminStorage.DeleteIdentityProvider(ctx, tenantID, idpID)
	})
}

// ensureUniqueProvider keeps provider routing unambiguous: one local accounts provider per partition, and one alias
// per tenant. The alias is tenant-wide because the idp_hint of an authorize request, the login page and the console
// resolve a provider by alias alone, without a partition or a type.
func (s *IdentityProviderService) ensureUniqueProvider(ctx context.Context, tenantID uuid.UUID, p model.IdentityProvider) error {
	existing, err := s.storage.GetIdentityProviders(ctx, tenantID)
	if err != nil {
		return err
	}
	verr := port.NewValidationError()
	for _, other := range existing {
		if other.ID == p.ID {
			continue
		}
		if other.Alias == p.Alias {
			verr.Add("alias", "this alias is already used by another provider of the tenant")
		}
		if other.PartitionID == p.PartitionID && p.IDPType == model.UsernamePasswordIDPType && other.IDPType == model.UsernamePasswordIDPType {
			verr.Add("idp_type", "this partition already has a local accounts provider")
		}
	}
	if verr.HasErrors() {
		return verr
	}
	return nil
}

// withConfigDefaults fills the security defaults a provider needs, so an unset value is never stored as zero.
func withConfigDefaults(idpType string, c model.IdentityProviderConfig) model.IdentityProviderConfig {
	if idpType == model.UsernamePasswordIDPType {
		if c.UsernameField == "" {
			c.UsernameField = "preferredUsername"
		}
		if c.MaxFailedVerificationCount == 0 {
			c.MaxFailedVerificationCount = 5
		}
		if c.PasswordBlockedTime == 0 {
			c.PasswordBlockedTime = 900
		}
	}
	if c.AAL == 0 {
		c.AAL = 1
	}
	if c.IAL == 0 {
		c.IAL = 1
	}
	return c
}

// refreshDiscovery fetches the provider's metadata from its discovery endpoint and takes the issuer and the
// stored metadata snapshot from the response. The issuer is therefore never a value the browser supplied. It does
// nothing for local providers or when no federation client is wired (unit tests that do not exercise discovery).
func (s *IdentityProviderService) refreshDiscovery(ctx context.Context, p *model.IdentityProvider) *port.ValidationError {
	if p.IDPType != model.OpenIDConnectIDPType || s.federationClient == nil {
		return nil
	}
	if msg := checkHTTPSURL(p.Config.DiscoveryEndpoint); msg != "" {
		verr := port.NewValidationError()
		verr.Add("discovery_endpoint", msg)
		return verr
	}

	meta, err := s.federationClient.FetchOIDCDiscoveryMetadata(ctx, p.Config.DiscoveryEndpoint)
	if err != nil || meta == nil || meta.Issuer == "" {
		slog.Warn("oidc discovery failed", "endpoint", p.Config.DiscoveryEndpoint, "err", err)
		verr := port.NewValidationError()
		verr.Add("discovery_endpoint", "could not retrieve valid provider metadata from this endpoint")
		return verr
	}

	p.Issuer = meta.Issuer
	if raw, err := json.Marshal(meta); err == nil {
		p.Config.DiscoveryResult = string(raw)
	}
	return nil
}
