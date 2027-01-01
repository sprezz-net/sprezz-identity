package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// PatchTenant saves one section. The stored tenant is re-read and only the submitted section is overlaid, so a
// save from one card can never drop settings it does not show (assurance levels, registration mode, secrets).
func (s *AdminTenantService) PatchTenant(ctx context.Context, cmd port.PatchTenantCommand) error {
	if err := cmd.Actor.Validate(); err != nil {
		return err
	}
	actor, tenant, err := s.authorize(ctx, cmd.Actor.TenantID, cmd.TenantID)
	if err != nil {
		return err
	}
	// The trail of the tenant that acts gets its own record when it is not the tenant that is changed.
	var actorTenant *model.Tenant
	if actor.ID != tenant.ID {
		actorTenant = actor
	}

	updated := *tenant
	verr := port.NewValidationError()
	switch cmd.Section {
	case port.TenantSectionGeneral:
		if err := s.overlayGeneral(ctx, &updated, cmd, verr); err != nil {
			return err
		}
	case port.TenantSectionSignup:
		return s.setSignup(ctx, tenant, cmd, actorTenant)
	case port.TenantSectionStatus:
		return s.setActive(ctx, actor, tenant, cmd)
	case port.TenantSectionRedirects:
		overlayRedirects(&updated, cmd, verr)
	case port.TenantSectionScopes:
		overlayScopes(&updated, cmd, verr)
	default:
		verr.Add("section", "unknown tenant section")
	}
	if verr.HasErrors() {
		return verr
	}
	return s.saveSection(ctx, cmd, *tenant, updated, actorTenant)
}

// saveSection saves the tenant as one section changed it and records the change. A change of the domain or of the redirect
// whitelist is one that an attacker with access would make to take over the sign-in of a tenant, so it is saved and recorded in
// one transaction: a change whose record could not be kept is undone. A new name and the scopes are recorded right after they are
// saved, and a failure to keep that record is counted and reported and does not undo them.
func (s *AdminTenantService) saveSection(ctx context.Context, cmd port.PatchTenantCommand, before, after model.Tenant, actorTenant *model.Tenant) error {
	change := adminChange{
		kind: model.TenantUpdatedEvent, tenant: &after, actor: cmd.Actor,
		target:  port.AuditTarget{Kind: "tenant", ID: after.ID.String()},
		changes: tenantChanges(cmd.Section, before, after),
		details: map[string]string{"section": string(cmd.Section), "tenant_domain": after.Domain},
	}
	if before.Domain != after.Domain {
		change.kind = model.TenantDomainChangedEvent
	}
	if len(change.changes) == 0 {
		return s.save(ctx, after) // nothing an administrator could see changed: nothing to record
	}

	if !isStrictTenantChange(cmd.Section, before, after) {
		if err := s.save(ctx, after); err != nil {
			return err
		}
		publishTenantChange(ctx, s.event, change, actorTenant)
		return s.followDomainChange(ctx, before, after)
	}

	var stored []port.AuditEvent
	if err := s.storage.InTransaction(ctx, func(txRepo port.Storage) error {
		txAdmin, ok := txRepo.(port.AdminStorage)
		if !ok {
			return fmt.Errorf("admin_tenant_service: storage repository context type assertion failure")
		}
		after.UpdatedAt = s.clock.Now()
		if err := txAdmin.CreateTenant(ctx, after); err != nil {
			return fmt.Errorf("admin_tenant_service: failed saving tenant: %w", err)
		}
		events, err := appendTenantChange(ctx, txRepo, change, actorTenant)
		stored = events
		return err
	}); err != nil {
		return err
	}
	logAdminChange(ctx, s.event, stored...)
	return s.followDomainChange(ctx, before, after)
}

// isStrictTenantChange says whether a change is saved and recorded in one transaction (see saveSection): a new domain, and any
// change of the redirect whitelist. A new name is not.
func isStrictTenantChange(section port.TenantSection, before, after model.Tenant) bool {
	return section == port.TenantSectionRedirects || before.Domain != after.Domain
}

// followDomainChange points the console group of a tenant at its new domain: the URIs it holds are derived from it.
func (s *AdminTenantService) followDomainChange(ctx context.Context, before, after model.Tenant) error {
	if before.Domain == after.Domain {
		return nil
	}
	return s.tenants.FollowDomainChange(ctx, after)
}

func (s *AdminTenantService) save(ctx context.Context, t model.Tenant) error {
	t.UpdatedAt = s.clock.Now()
	if err := s.adminStorage.CreateTenant(ctx, t); err != nil {
		return fmt.Errorf("admin_tenant_service: failed saving tenant: %w", err)
	}
	return nil
}

// overlayGeneral changes the name and the domain. The system tenant's domain is the key its bootstrap, admin
// issuer and redirect URIs hang off, so it can never be changed here.
func (s *AdminTenantService) overlayGeneral(ctx context.Context, t *model.Tenant, cmd port.PatchTenantCommand, verr *port.ValidationError) error {
	name, domain := strings.TrimSpace(cmd.Name), normalizeDomain(cmd.Domain)
	validateTenantName(name, verr)
	if t.IsSystem && domain != t.Domain {
		return port.ErrSystemManaged
	}
	if !t.IsSystem {
		validateDomain(domain, verr)
	}
	if verr.HasErrors() {
		return nil
	}
	if domain != t.Domain {
		if err := s.ensureDomainFree(ctx, domain, t.ID, verr); err != nil {
			return err
		}
	}
	t.Name, t.Domain = name, domain
	return nil
}

// ensureDomainFree makes sure no other tenant already owns the domain.
func (s *AdminTenantService) ensureDomainFree(ctx context.Context, domain string, self uuid.UUID, verr *port.ValidationError) error {
	other, err := s.storage.ResolveTenantByDomain(ctx, domain)
	if err != nil {
		if errors.Is(err, port.ErrTenantNotFound) {
			return nil
		}
		return fmt.Errorf("admin_tenant_service: failed checking domain: %w", err)
	}
	if other.ID != self {
		verr.Add("domain", "another tenant already uses this domain")
	}
	return nil
}

// overlayRedirects replaces the redirect whitelist and the default. Entries are exact URIs; the default must be one
// of them. The system tenant must keep the two URIs the admin console itself relies on.
func overlayRedirects(t *model.Tenant, cmd port.PatchTenantCommand, verr *port.ValidationError) {
	whitelist := validateWhitelist(cmd.RedirectWhitelist, "redirect_whitelist", verr)
	def := resolveDefaultRedirect(cmd.DefaultRedirectURI, whitelist, verr)
	if t.IsSystem {
		for _, required := range adminRedirects(*t) {
			if !slices.Contains(whitelist, required) {
				verr.Add("redirect_whitelist", "the administrative tenant must keep "+required)
			}
		}
	}
	if verr.HasErrors() {
		return
	}
	t.Config.RedirectWhitelist, t.Config.DefaultRedirectURI = whitelist, def
}

// adminRedirects are the entries the whitelist of the administrative tenant must always hold: its own console, and the
// patterns that let the consoles of the other tenants (which sign in through it) pass its ceiling. The exact URIs of
// those consoles are registered in their own groups, and those decide.
func adminRedirects(t model.Tenant) []string {
	base := t.GetBaseURI()
	return append([]string{base + port.RouteAdmin, base + port.RouteFederationCallback}, consoleRedirectPatterns(t.Scheme)...)
}

// withRequiredRedirects adds the required entries that a whitelist lacks, keeping everything else as it is.
func withRequiredRedirects(whitelist, required []string) ([]string, bool) {
	merged, changed := append([]string{}, whitelist...), false
	for _, entry := range required {
		if !slices.Contains(merged, entry) {
			merged, changed = append(merged, entry), true
		}
	}
	return merged, changed
}

// overlayScopes replaces the scope and audience lists the tenant offers.
func overlayScopes(t *model.Tenant, cmd port.PatchTenantCommand, verr *port.ValidationError) {
	scopes, audiences := cleanUnique(cmd.PredefinedScopes), cleanUnique(cmd.PredefinedAudiences)
	validateTenantScopes(scopes, verr)
	validateTenantAudiences(audiences, verr)
	if verr.HasErrors() {
		return
	}
	t.Config.PredefinedScopes, t.Config.PredefinedAudiences = scopes, audiences
}

// setSignup delegates to the tenant service so closing signup on the system tenant keeps its side effect of
// ending the sessions that were created while registration was open. Whether registration is open is a setting of the tenant, so
// a change of it is recorded like the others, after it was made.
func (s *AdminTenantService) setSignup(ctx context.Context, t *model.Tenant, cmd port.PatchTenantCommand, actorTenant *model.Tenant) error {
	if _, err := s.tenants.ToggleSignup(ctx, t.ID, cmd.AllowSignup); err != nil {
		return fmt.Errorf("admin_tenant_service: failed changing registration: %w", err)
	}
	if t.Config.AllowSignup == cmd.AllowSignup {
		return nil
	}
	publishTenantChange(ctx, s.event, adminChange{
		kind: model.TenantUpdatedEvent, tenant: t, actor: cmd.Actor,
		target:  port.AuditTarget{Kind: "tenant", ID: t.ID.String()},
		changes: changedAttributes([3]string{"allow_signup", strconv.FormatBool(t.Config.AllowSignup), strconv.FormatBool(cmd.AllowSignup)}),
		details: map[string]string{"section": string(port.TenantSectionSignup), "tenant_domain": t.Domain},
	}, actorTenant)
	return nil
}

// tenantChanges lists what a section changed, with the values an administrator sees. Only the attributes of the section are
// compared, and the ones that stayed the same are left out. Nothing in a tenant is a secret, so the values are kept; the
// redirect URIs and the scopes are lists and are written as one value each, separated by a space.
func tenantChanges(section port.TenantSection, before, after model.Tenant) []model.AttributeChange {
	switch section {
	case port.TenantSectionGeneral:
		return changedAttributes(
			[3]string{"name", before.Name, after.Name},
			[3]string{"domain", before.Domain, after.Domain},
		)
	case port.TenantSectionRedirects:
		return changedAttributes(
			[3]string{"redirect_whitelist", strings.Join(before.Config.RedirectWhitelist, " "), strings.Join(after.Config.RedirectWhitelist, " ")},
			[3]string{"default_redirect_uri", before.Config.DefaultRedirectURI, after.Config.DefaultRedirectURI},
		)
	case port.TenantSectionScopes:
		return changedAttributes(
			[3]string{"predefined_scopes", strings.Join(before.Config.PredefinedScopes, " "), strings.Join(after.Config.PredefinedScopes, " ")},
			[3]string{"predefined_audiences", strings.Join(before.Config.PredefinedAudiences, " "), strings.Join(after.Config.PredefinedAudiences, " ")},
		)
	}
	return nil
}
