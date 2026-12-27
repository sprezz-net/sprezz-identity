package memory

import (
	"context"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

func (s *Storage) ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tenant, ok := s.tenants[domain]
	if !ok {
		return nil, port.ErrTenantNotFound
	}
	clone := *tenant
	if clone.Config.PredefinedScopes == nil {
		clone.Config.PredefinedScopes = []string{"openid", "profile", "email", "offline_access"}
	}
	if clone.Config.PredefinedAudiences == nil {
		clone.Config.PredefinedAudiences = []string{}
	}
	if clone.Config.RedirectWhitelist == nil {
		clone.Config.RedirectWhitelist = []string{}
	}
	if clone.Scheme == "" {
		clone.Scheme = model.SchemeHttps
		if s.appEnv == "local" {
			clone.Scheme = model.SchemeHttp
		}
	}
	return &clone, nil
}

func (s *Storage) ResolveTenantByUUID(ctx context.Context, tenantID uuid.UUID) (*model.Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, tenant := range s.tenants {
		if tenant.ID == tenantID {
			clone := *tenant
			if clone.Config.PredefinedScopes == nil {
				clone.Config.PredefinedScopes = []string{"openid", "profile", "email", "offline_access"}
			}
			if clone.Config.PredefinedAudiences == nil {
				clone.Config.PredefinedAudiences = []string{}
			}
			if clone.Config.RedirectWhitelist == nil {
				clone.Config.RedirectWhitelist = []string{}
			}
			if clone.Scheme == "" {
				clone.Scheme = model.SchemeHttps
				if s.appEnv == "local" {
					clone.Scheme = model.SchemeHttp
				}
			}
			return &clone, nil
		}
	}
	return nil, port.ErrTenantNotFound
}

func (s *Storage) GetAllTenants(ctx context.Context) ([]model.Tenant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	scheme := model.SchemeHttps
	if s.appEnv == "local" {
		scheme = model.SchemeHttp
	}

	var result []model.Tenant
	for _, t := range s.tenants {
		clone := *t
		clone.Scheme = scheme
		result = append(result, clone)
	}
	return result, nil
}

// GetAllTenantUsage counts what every tenant owns.
func (s *Storage) GetAllTenantUsage(ctx context.Context) ([]model.TenantUsage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	usage := make([]model.TenantUsage, 0, len(s.tenants))
	for _, t := range s.tenants {
		u := model.TenantUsage{TenantID: t.ID, Providers: len(s.providers[t.ID.String()]), Partitions: len(s.partitions[t.ID.String()])}
		for _, p := range s.userProfiles {
			if p.TenantID == t.ID {
				u.Users++
			}
		}
		for _, a := range s.applications {
			if a.TenantID == t.ID {
				u.Applications++
			}
		}
		for _, g := range s.groups {
			if g.TenantID == t.ID {
				u.Groups++
			}
		}
		for _, p := range s.profiles {
			if p.TenantID == t.ID {
				u.Profiles++
			}
		}
		usage = append(usage, u)
	}
	return usage, nil
}

// DeleteTenant removes a non-system tenant. System tenants are never deleted.
func (s *Storage) DeleteTenant(ctx context.Context, tenantUUID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for domain, t := range s.tenants {
		if t.ID != tenantUUID || t.IsSystem {
			continue
		}
		delete(s.tenants, domain)
		return nil
	}
	return port.ErrTenantNotFound
}

func (s *Storage) CreateTenant(ctx context.Context, tenant model.Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Maintain idempotent unique domain constraints matching your SQL logic
	for _, existing := range s.tenants {
		if existing.ID == tenant.ID && existing.Domain != tenant.Domain {
			return fmt.Errorf("tenant with UUID %s already exists", tenant.ID)
		}
	}

	clone := tenant
	if clone.Scheme == "" {
		clone.Scheme = model.SchemeHttps
		if s.appEnv == "local" {
			clone.Scheme = model.SchemeHttp
		}
	}

	// ENCAPSULATED SIDE EFFECT: Automate default partition mapping if completely empty
	tenantKey := clone.ID.String()
	parts, exists := s.partitions[tenantKey]
	if !exists || len(parts) == 0 {
		if !exists {
			s.partitions[tenantKey] = make(map[int64]model.Partition)
		}

		// Simulate database auto-incrementing integer key allocation
		allocatedID := int64(len(s.partitions[tenantKey]) + 1)
		defaultPartition := model.Partition{
			ID:        allocatedID,
			TenantID:  clone.ID,
			Name:      "default",
			AliasName: "default", // Aligned straight to your exact schema field names
		}

		// Persist the partition entry directly into the mock grid
		s.partitions[tenantKey][allocatedID] = defaultPartition

		// Self-link the tenant clone pointer natively to mimic the database transaction
		clone.DefaultPartition = &allocatedID
	}

	s.tenants[clone.Domain] = &clone
	return nil
}
