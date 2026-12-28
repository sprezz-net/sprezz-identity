package memory

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// tenantKnown reports whether a tenant exists. The caller holds the lock.
func (s *Storage) tenantKnown(tenantID uuid.UUID) bool {
	for _, t := range s.tenants {
		if t.ID == tenantID {
			return true
		}
	}
	return false
}

// sortedProviders is the providers of a tenant in the order the database lists them: by alias, which is unique in the tenant.
func sortedProviders(in []model.IdentityProvider) []model.IdentityProvider {
	slices.SortFunc(in, func(a, b model.IdentityProvider) int { return strings.Compare(a.Alias, b.Alias) })
	return in
}

// CreateIdentityProvider saves a provider, as the SQL upsert does: a provider of a tenant that does not exist, or in a
// partition that is not one of that tenant, is refused; the alias is unique in the tenant; and saving the same provider
// again (the same tenant, partition, type and alias) is an update that keeps the row and its creation time.
func (s *Storage) CreateIdentityProvider(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.tenantKnown(tenantID) {
		return port.ErrTenantNotFound
	}
	if _, ok := s.partitions[tenantID.String()][provider.PartitionID]; !ok {
		return port.ErrPartitionNotFound
	}
	if _, ok := s.providers[tenantID.String()]; !ok {
		s.providers[tenantID.String()] = make(map[uuid.UUID]model.IdentityProvider)
	}
	providers := s.providers[tenantID.String()]

	// The row this save is an update of: the one with the same key (tenant, partition, type, alias), or the one with the
	// same id. A provider that is neither is a new row, and its alias must be free in the tenant.
	var target *model.IdentityProvider
	for id, other := range providers {
		if sameProviderKey(other, provider) {
			other := other
			target = &other
			break
		}
		if other.Alias == provider.Alias && id != provider.ID {
			return port.ErrAliasAlreadyExists
		}
	}
	if target == nil {
		if existing, ok := providers[provider.ID]; ok {
			// The id is the primary key: a second row with it is refused, whatever its alias.
			_ = existing
			return fmt.Errorf("identity provider id %s: %w", provider.ID, port.ErrAlreadyExists)
		}
		now := time.Now().UTC()
		provider.CreatedAt, provider.UpdatedAt = now, now
		provider.TenantID = tenantID
		providers[provider.ID] = provider
		return nil
	}

	// An update: the row keeps its id and its creation time, and the fields the upsert sets are replaced. One-way ratchet,
	// like the SQL: a provider can be flagged as system-managed but never unflagged.
	target.Enabled, target.Config, target.Name, target.Issuer = provider.Enabled, provider.Config, provider.Name, provider.Issuer
	target.IsSystem = target.IsSystem || provider.IsSystem
	target.UpdatedAt = time.Now().UTC()
	providers[target.ID] = *target
	return nil
}

// sameProviderKey reports whether two providers are the same row to the SQL upsert, which resolves a provider by
// (tenant, partition, type, alias): saving such a provider under a new id updates the old one.
func sameProviderKey(a, b model.IdentityProvider) bool {
	return a.PartitionID == b.PartitionID && a.IDPType == b.IDPType && a.Alias == b.Alias
}

// DeleteIdentityProvider purges a specific identity provider entry from the tenant context catalog.
func (s *Storage) DeleteIdentityProvider(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	providers := s.providers[tenantID.String()]
	existing, exists := providers[idpID]
	if !exists || existing.IsSystem {
		return port.ErrIdentityProviderNotFound
	}
	for _, g := range s.groups {
		if g.TenantID == tenantID && slices.Contains(g.AllowedIDPIDs, idpID) {
			return port.ErrInUse
		}
	}

	delete(providers, idpID)
	return nil
}

// GetIdentityProviderUsage reports linked users, allowing groups and the last sign-in for every provider.
func (s *Storage) GetIdentityProviderUsage(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProviderUsage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	usage := []model.IdentityProviderUsage{}
	for id := range s.providers[tenantID.String()] {
		entry := model.IdentityProviderUsage{ProviderID: id, GroupIDs: []uuid.UUID{}, GroupNames: []string{}}
		for _, ident := range s.identities {
			if ident.IdentityProviderID != id {
				continue
			}
			entry.LinkedUsers++
			if ident.LastLoginAt != nil && (entry.LastLoginAt == nil || ident.LastLoginAt.After(*entry.LastLoginAt)) {
				last := *ident.LastLoginAt
				entry.LastLoginAt = &last
			}
		}
		for _, g := range s.groups {
			if g.TenantID == tenantID && slices.Contains(g.AllowedIDPIDs, id) {
				entry.GroupIDs = append(entry.GroupIDs, g.ID)
				entry.GroupNames = append(entry.GroupNames, g.GroupName)
			}
		}
		usage = append(usage, entry)
	}
	return usage, nil
}

// GetEnabledIdentityProviders lists the enabled providers of the tenant by alias. A tenant without providers, or that does
// not exist, has none: the database answers the same for both.
func (s *Storage) GetEnabledIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]model.IdentityProvider, 0)
	for _, provider := range s.providers[tenantID.String()] {
		if provider.Enabled {
			result = append(result, provider)
		}
	}
	return sortedProviders(result), nil
}

// GetIdentityProviders lists every provider of the tenant, newest first and by alias among providers made together, as
// the database does.
func (s *Storage) GetIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := make([]model.IdentityProvider, 0, len(s.providers[tenantID.String()]))
	for _, p := range s.providers[tenantID.String()] {
		res = append(res, p)
	}
	slices.SortFunc(res, func(a, b model.IdentityProvider) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.Alias, b.Alias)
	})
	return res, nil
}

// GetPartitionsWithProviders lists the partitions of the tenant by name, each with its enabled providers by alias. The
// database hands the console a summary of each provider (id, alias, type, enabled, partition), and so does this.
func (s *Storage) GetPartitionsWithProviders(ctx context.Context, tenantID uuid.UUID) ([]model.PartitionWithProviders, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	partsMap := s.partitions[tenantID.String()]
	result := make([]model.PartitionWithProviders, 0, len(partsMap))
	for _, p := range partsMap {
		matched := []model.IdentityProvider(nil)
		for _, idp := range s.providers[tenantID.String()] {
			if idp.PartitionID == p.ID && idp.Enabled {
				matched = append(matched, model.IdentityProvider{ID: idp.ID, Alias: idp.Alias, IDPType: idp.IDPType, Enabled: idp.Enabled, PartitionID: idp.PartitionID})
			}
		}
		result = append(result, model.PartitionWithProviders{PartitionID: p.ID, PartitionName: p.AliasName, Providers: sortedProviders(matched)})
	}
	slices.SortFunc(result, func(a, b model.PartitionWithProviders) int { return strings.Compare(a.PartitionName, b.PartitionName) })
	return result, nil
}

// GetIdentityProviderByAlias returns the provider of the tenant with this alias, like the unique (tenant, alias) key
// of the database does, or ErrIdentityProviderNotFound.
func (s *Storage) GetIdentityProviderByAlias(ctx context.Context, tenantID uuid.UUID, alias string) (*model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, provider := range s.providers[tenantID.String()] {
		if provider.Alias == alias {
			clone := provider
			return &clone, nil
		}
	}
	return nil, fmt.Errorf("identity provider alias %s not found: %w", alias, port.ErrIdentityProviderNotFound)
}

func (s *Storage) GetIdentityProviderByUUID(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) (*model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tenantProviders, ok := s.providers[tenantID.String()]
	if !ok {
		return nil, port.ErrIdentityProviderNotFound
	}
	p, ok := tenantProviders[idpID]
	if !ok {
		return nil, port.ErrIdentityProviderNotFound
	}
	clone := p
	return &clone, nil
}

// GetIdentityProvidersByTypeAndPartition lists the providers of one type in one partition of the tenant, by alias.
func (s *Storage) GetIdentityProvidersByTypeAndPartition(ctx context.Context, tenantID uuid.UUID, partitionID int64, idpType string) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.IdentityProvider
	for _, p := range s.providers[tenantID.String()] {
		if p.IDPType == idpType && p.PartitionID == partitionID {
			result = append(result, p)
		}
	}
	return sortedProviders(result), nil
}

// GetIdentityProvidersByUUIDs lists the providers of the tenant among the given ids, by alias. An id that is not a provider
// of the tenant is left out.
func (s *Storage) GetIdentityProvidersByUUIDs(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.IdentityProvider
	for _, id := range ids {
		if p, ok := s.providers[tenantID.String()][id]; ok {
			result = append(result, p)
		}
	}
	return sortedProviders(result), nil
}
