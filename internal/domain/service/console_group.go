package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// The administrative console of every tenant signs in through the administrative tenant, as a client of its own.
// Each console registers (dynamic client registration) into a group of its own in the administrative tenant, holding
// the exact URIs of that one console and nothing else. The administrative tenant's redirect whitelist is only a
// coarse ceiling made of the three wildcard patterns below: the exact match against the group decides.

// consoleRedirectPatterns are the whitelist entries the administrative tenant needs so the consoles of the other
// tenants can pass its ceiling. They are patterns because the hosts of the consoles are not known in advance.
func consoleRedirectPatterns(scheme string) []string {
	return []string{
		scheme + "://*" + port.RouteFederationCallback,
		scheme + "://*" + port.RouteAdmin,
		scheme + "://*" + port.RouteAdmin + port.RouteAdminLogout,
	}
}

// consoleGroupURIs are the exact URIs of the console of one tenant.
type consoleGroupURIs struct {
	callback   string
	postLogout string
	frontLogin string
}

func consoleURIsOf(tenant model.Tenant) consoleGroupURIs {
	base := tenant.GetBaseURI()
	return consoleGroupURIs{
		callback:   base + port.RouteFederationCallback,
		postLogout: base + port.RouteAdmin,
		frontLogin: base + port.RouteAdmin + port.RouteAdminLogout,
	}
}

// ensureConsoleGroup creates the group of the console of a tenant in the administrative tenant, as a copy of the local
// administrative group with the URIs of that console. It does nothing when the group exists already, and when there
// is no administrative tenant yet (the administrative tenant itself, or a fresh installation: its own bootstrap runs
// first and has no console of another tenant to serve).
func ensureConsoleGroup(ctx context.Context, storage port.Storage, adminStorage port.AdminStorage, adminDomain string, tenant model.Tenant, now time.Time) error {
	adminTenant, err := storage.ResolveTenantByDomain(ctx, adminDomain)
	if errors.Is(err, port.ErrTenantNotFound) || (err == nil && adminTenant.ID == tenant.ID) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("console group: administrative tenant unresolvable: %w", err)
	}

	name := model.ConsoleGroupName(tenant.ID)
	if _, err := storage.GetGroupByName(ctx, adminTenant.ID, name); err == nil {
		return nil
	} else if !errors.Is(err, port.ErrGroupNotFound) {
		return fmt.Errorf("console group: lookup failed: %w", err)
	}

	template, err := storage.GetGroupByName(ctx, adminTenant.ID, model.LocalAdminUIGroupName)
	if err != nil {
		return fmt.Errorf("console group: the template group %s is missing: %w", model.LocalAdminUIGroupName, err)
	}

	uris := consoleURIsOf(tenant)
	group := model.ApplicationGroup{
		ID:                     uuid.New(),
		TenantID:               adminTenant.ID,
		GroupName:              name,
		IsEnabled:              true,
		IsSystem:               true,
		AllowedScopes:          append([]string{}, template.AllowedScopes...),
		DefaultScopes:          append([]string{}, template.DefaultScopes...),
		AllowedAudiences:       append([]string{}, template.AllowedAudiences...),
		AllowedIDPIDs:          append([]uuid.UUID{}, template.AllowedIDPIDs...),
		DefaultIDPID:           template.DefaultIDPID,
		RedirectURIs:           []string{uris.callback},
		PostLogoutRedirectURIs: []string{uris.postLogout},
		FrontChannelLogoutURI:  uris.frontLogin,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := adminStorage.CreateApplicationGroup(ctx, adminTenant.ID, group); err != nil {
		return fmt.Errorf("console group: could not create %s: %w", name, err)
	}
	return nil
}

// removeConsoleGroup removes the console group of a tenant, and the client registered in it, from the administrative
// tenant. It does nothing when there is no administrative tenant or no group.
func removeConsoleGroup(ctx context.Context, storage port.Storage, adminStorage port.AdminStorage, adminDomain string, tenantID uuid.UUID) error {
	adminTenant, err := storage.ResolveTenantByDomain(ctx, adminDomain)
	if errors.Is(err, port.ErrTenantNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("console group: administrative tenant unresolvable: %w", err)
	}
	if err := adminStorage.DeleteApplicationGroupWithApplications(ctx, adminTenant.ID, model.ConsoleGroupName(tenantID)); err != nil {
		return fmt.Errorf("console group: could not remove the group of tenant %s: %w", tenantID, err)
	}
	return nil
}

// moveConsoleGroupURIs points the console group of a tenant at its new domain. A tenant that has no console group
// (one that never signed in to its console, or created before the administrative tenant) is left alone.
func moveConsoleGroupURIs(ctx context.Context, storage port.Storage, adminStorage port.AdminStorage, adminDomain string, tenant model.Tenant, now time.Time) error {
	adminTenant, err := storage.ResolveTenantByDomain(ctx, adminDomain)
	if errors.Is(err, port.ErrTenantNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("console group: administrative tenant unresolvable: %w", err)
	}
	group, err := storage.GetGroupByName(ctx, adminTenant.ID, model.ConsoleGroupName(tenant.ID))
	if errors.Is(err, port.ErrGroupNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("console group: lookup failed: %w", err)
	}

	uris := consoleURIsOf(tenant)
	group.RedirectURIs = []string{uris.callback}
	group.PostLogoutRedirectURIs = []string{uris.postLogout}
	group.FrontChannelLogoutURI = uris.frontLogin
	group.UpdatedAt = now
	if err := adminStorage.UpdateApplicationGroup(ctx, adminTenant.ID, *group); err != nil {
		return fmt.Errorf("console group: could not update %s: %w", group.GroupName, err)
	}
	return nil
}
