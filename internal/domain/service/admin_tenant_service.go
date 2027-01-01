package service

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// AdminTenantService manages tenants for console administrators.
//
// Access rule, enforced here so every caller is covered: the administrative (system) tenant may list, create, edit
// and delete every tenant; any other tenant may only see and edit itself and can never delete or create tenants.
type AdminTenantService struct {
	storage      port.Storage
	adminStorage port.AdminStorage
	clock        port.Clock
	tenants      port.TenantUseCase
	event        port.Event
}

// WithEvent gives the service the place where the events of the changes it makes are published. Without one nothing is.
func (s *AdminTenantService) WithEvent(e port.Event) *AdminTenantService {
	s.event = e
	return s
}

var _ port.AdminTenantUseCase = (*AdminTenantService)(nil)

func NewAdminTenantService(s port.Storage, as port.AdminStorage, cl port.Clock, tenants port.TenantUseCase) *AdminTenantService {
	return &AdminTenantService{storage: s, adminStorage: as, clock: cl, tenants: tenants}
}

// actor loads the acting tenant. It is the single place that decides whether the caller is the system tenant.
func (s *AdminTenantService) actor(ctx context.Context, actingTenant uuid.UUID) (*model.Tenant, error) {
	t, err := s.storage.ResolveTenantByUUID(ctx, actingTenant)
	if err != nil {
		return nil, err
	}
	if err := requireActiveTenant(t); err != nil {
		return nil, err
	}
	return t, nil
}

// authorize returns the target tenant when the actor may manage it, and ErrForbidden otherwise. An unknown or
// foreign tenant is reported as forbidden to a non-system actor, so tenant IDs cannot be probed.
func (s *AdminTenantService) authorize(ctx context.Context, actingTenant, target uuid.UUID) (*model.Tenant, *model.Tenant, error) {
	actor, err := s.actor(ctx, actingTenant)
	if err != nil {
		return nil, nil, err
	}
	if !actor.IsSystem && actor.ID != target {
		return nil, nil, port.ErrForbidden
	}
	tenant := actor
	if actor.ID != target {
		if tenant, err = s.storage.ResolveTenantByUUID(ctx, target); err != nil {
			return nil, nil, err
		}
	}
	return actor, tenant, nil
}

// ListTenants returns every tenant for the system tenant and only the acting tenant otherwise.
func (s *AdminTenantService) ListTenants(ctx context.Context, actingTenant uuid.UUID) ([]port.TenantDetail, error) {
	actor, err := s.actor(ctx, actingTenant)
	if err != nil {
		return nil, err
	}
	tenants := []model.Tenant{*actor}
	if actor.IsSystem {
		if tenants, err = s.adminStorage.GetAllTenants(ctx); err != nil {
			return nil, fmt.Errorf("admin_tenant_service: failed listing tenants: %w", err)
		}
	}
	usage, err := s.usageByTenant(ctx)
	if err != nil {
		return nil, err
	}

	details := make([]port.TenantDetail, 0, len(tenants))
	for _, t := range tenants {
		details = append(details, port.TenantDetail{Tenant: t, Usage: usage[t.ID]})
	}
	sort.SliceStable(details, func(i, j int) bool {
		return strings.ToLower(details[i].Tenant.Name) < strings.ToLower(details[j].Tenant.Name)
	})
	return details, nil
}

func (s *AdminTenantService) usageByTenant(ctx context.Context) (map[uuid.UUID]model.TenantUsage, error) {
	rows, err := s.adminStorage.GetAllTenantUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin_tenant_service: failed counting tenant contents: %w", err)
	}
	usage := make(map[uuid.UUID]model.TenantUsage, len(rows))
	for _, row := range rows {
		usage[row.TenantID] = row
	}
	return usage, nil
}

// GetTenant returns one tenant with what it owns.
func (s *AdminTenantService) GetTenant(ctx context.Context, actingTenant, id uuid.UUID) (*port.TenantDetail, error) {
	_, tenant, err := s.authorize(ctx, actingTenant, id)
	if err != nil {
		return nil, err
	}
	usage, err := s.usageByTenant(ctx)
	if err != nil {
		return nil, err
	}
	return &port.TenantDetail{Tenant: *tenant, Usage: usage[tenant.ID]}, nil
}

// DeleteTenant delegates to the tenant service, which refuses system tenants, the acting tenant and a wrong
// confirmation. Only the system tenant may delete anything.
func (s *AdminTenantService) DeleteTenant(ctx context.Context, cmd port.DeleteTenantCommand) error {
	if err := cmd.Actor.Validate(); err != nil {
		return err
	}
	actor, err := s.actor(ctx, cmd.Actor.TenantID)
	if err != nil {
		return err
	}
	if !actor.IsSystem {
		return port.ErrForbidden
	}
	return s.tenants.DeleteTenant(ctx, cmd)
}

// CreateTenant adds a tenant. Only the system tenant may do this. Provisioning (partitions, the admin SSO link and
// the default settings) is done by the tenant service, so a console-created tenant is identical to any other.
func (s *AdminTenantService) CreateTenant(ctx context.Context, cmd port.CreateTenantFromConsoleCommand) (*model.Tenant, error) {
	if err := cmd.Actor.Validate(); err != nil {
		return nil, err
	}
	actor, err := s.actor(ctx, cmd.Actor.TenantID)
	if err != nil {
		return nil, err
	}
	if !actor.IsSystem {
		return nil, port.ErrForbidden
	}

	name, domain := strings.TrimSpace(cmd.Name), normalizeDomain(cmd.Domain)
	verr := port.NewValidationError()
	validateTenantName(name, verr)
	validateDomain(domain, verr)
	if verr.HasErrors() {
		return nil, verr
	}
	if err := s.ensureDomainFree(ctx, domain, uuid.Nil, verr); err != nil {
		return nil, err
	}
	if verr.HasErrors() {
		return nil, verr
	}

	created, err := s.tenants.CreateTenant(ctx, port.CreateTenantCommand{TenantName: name, DomainName: domain})
	if err != nil {
		return nil, err
	}
	// Created from the console of the system tenant: the first entry of the trail of the new tenant says who made it, and the
	// system tenant keeps its record of having made it. Published after the creation, which has its own transaction.
	publishTenantChange(ctx, s.event, adminChange{
		kind: model.TenantCreatedEvent, tenant: created, actor: cmd.Actor,
		target:  port.AuditTarget{Kind: "tenant", ID: created.ID.String()},
		details: tenantDescribes(created),
	}, actor)
	return created, nil
}

// setActive activates or deactivates a tenant.
//
// Only the administrative tenant may do it, and never to itself or to another system tenant: that would shut out
// the console the change is made from. Deactivating ends every live session and refresh token of the tenant, so
// the change takes effect now and not when the next token expires. Reactivating restores nothing; people sign in
// again.
//
// The status, the ending of the sessions and the event are one transaction. A tenant is not switched off or on without the record
// of who did it, and the record is not left behind for a change that failed. The sessions are ended in the same transaction, so a
// tenant that is recorded as deactivated has none left.
func (s *AdminTenantService) setActive(ctx context.Context, actor, target *model.Tenant, cmd port.PatchTenantCommand) error {
	if !actor.IsSystem {
		return port.ErrForbidden
	}
	if target.IsSystem {
		return port.ErrSystemManaged
	}
	if target.ID == actor.ID {
		return port.ErrOwnAccount
	}
	if target.IsActive == cmd.Active {
		return nil
	}

	updated := *target
	updated.IsActive = cmd.Active
	updated.UpdatedAt = s.clock.Now()
	kind := model.TenantActivatedEvent
	if !cmd.Active {
		kind = model.TenantDeactivatedEvent
	}
	change := adminChange{
		kind: kind, tenant: target, actor: cmd.Actor,
		target:  port.AuditTarget{Kind: "tenant", ID: target.ID.String()},
		changes: changedAttributes([3]string{"active", strconv.FormatBool(target.IsActive), strconv.FormatBool(cmd.Active)}),
		details: tenantDescribes(target),
	}
	change.severity = model.AuditSeverityWarning

	var stored []port.AuditEvent
	if err := s.storage.InTransaction(ctx, func(txRepo port.Storage) error {
		txAdmin, ok := txRepo.(port.AdminStorage)
		if !ok {
			return fmt.Errorf("admin_tenant_service: storage repository context type assertion failure")
		}
		if err := txAdmin.CreateTenant(ctx, updated); err != nil {
			return fmt.Errorf("admin_tenant_service: failed saving tenant: %w", err)
		}
		if !cmd.Active {
			if err := txRepo.PurgeTenantSessionsAndTokens(ctx, target.ID); err != nil {
				return fmt.Errorf("tenant deactivated, but ending its sessions failed: %w", err)
			}
		}
		events, err := appendTenantChange(ctx, txRepo, change, actor)
		stored = events
		return err
	}); err != nil {
		return err
	}
	slog.Warn("tenant status changed", "tenant_id", target.ID, "tenant_domain", target.Domain, "active", cmd.Active, "by_tenant", actor.ID)
	logAdminChange(ctx, s.event, stored...)
	return nil
}
