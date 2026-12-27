package memory

import (
	"context"
	"fmt"
	"slices"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

func (s *Storage) CreateIdentityProvider(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.providers[tenantID.String()]; !ok {
		s.providers[tenantID.String()] = make(map[uuid.UUID]model.IdentityProvider)
	}
	// The alias is unique per tenant, like the (tenant, alias) key of the database. Saving the same provider again is an update.
	for id, other := range s.providers[tenantID.String()] {
		if other.Alias == provider.Alias && id != provider.ID && !sameProviderKey(other, provider) {
			return port.ErrAliasAlreadyExists
		}
	}
	provider.Issuer = provider.Config.DiscoveryEndpoint
	// One-way ratchet, like the SQL upsert: a provider can be flagged as system-managed but never unflagged.
	if existing, ok := s.providers[tenantID.String()][provider.ID]; ok && existing.IsSystem {
		provider.IsSystem = true
	}
	s.providers[tenantID.String()][provider.ID] = provider
	return nil
}

// sameProviderKey reports whether two providers are the same row to the SQL upsert, which resolves a provider by
// (tenant, partition, type, alias): saving such a provider under a new id replaces the old one.
func sameProviderKey(a, b model.IdentityProvider) bool {
	return a.PartitionID == b.PartitionID && a.IDPType == b.IDPType && a.Alias == b.Alias
}

// DeleteIdentityProvider purges a specific identity provider entry from the tenant context catalog.
func (s *Storage) DeleteIdentityProvider(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	providers, ok := s.providers[tenantID.String()]
	if !ok {
		return port.ErrTenantNotFound
	}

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

func (s *Storage) GetIdentityProviderByType(ctx context.Context, tenantID uuid.UUID, idpType string) (*model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	providers, ok := s.providers[tenantID.String()]
	if !ok {
		return nil, port.ErrTenantNotFound
	}

	for _, provider := range providers {
		if provider.IDPType == idpType && provider.Enabled {
			clone := provider
			return &clone, nil
		}
	}

	return nil, port.ErrIdentityProviderNotFound
}

func (s *Storage) GetEnabledIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	providers, ok := s.providers[tenantID.String()]
	if !ok {
		return nil, port.ErrTenantNotFound
	}

	result := make([]model.IdentityProvider, 0)
	for _, provider := range providers {
		if provider.Enabled {
			clone := provider
			result = append(result, clone)
		}
	}
	return result, nil
}

// GetIdentityProviders returns all identity provider definitions associated with the tenant.
func (s *Storage) GetIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	providers, ok := s.providers[tenantID.String()]
	if !ok {
		return []model.IdentityProvider{}, nil
	}

	res := make([]model.IdentityProvider, 0, len(providers))
	for _, p := range providers {
		clone := p
		res = append(res, clone)
	}
	return res, nil
}

func (s *Storage) GetPartitionsWithProviders(ctx context.Context, tenantID uuid.UUID) ([]model.PartitionWithProviders, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	partsMap, exists := s.partitions[tenantID.String()]
	if !exists {
		return []model.PartitionWithProviders{}, nil
	}

	result := make([]model.PartitionWithProviders, 0, len(partsMap))
	tenantProviders := s.providers[tenantID.String()]

	for _, p := range partsMap {
		var matched []model.IdentityProvider
		for _, idp := range tenantProviders {
			if idp.PartitionID == p.ID && idp.Enabled {
				matched = append(matched, idp)
			}
		}
		result = append(result, model.PartitionWithProviders{
			PartitionID:   p.ID,
			PartitionName: p.AliasName,
			Providers:     matched,
		})
	}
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

func (s *Storage) GetIdentityProvidersByTypeAndPartition(ctx context.Context, tenantID uuid.UUID, partitionID int64, idpType string) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.IdentityProvider
	tenantProviders, ok := s.providers[tenantID.String()]
	if !ok {
		return nil, nil
	}
	for _, p := range tenantProviders {
		if p.IDPType == idpType && (partitionID == 0 || p.PartitionID == partitionID) {
			result = append(result, p)
		}
	}
	return result, nil
}

func (s *Storage) GetIdentityProvidersByUUIDs(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]model.IdentityProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.IdentityProvider
	tenantProviders, ok := s.providers[tenantID.String()]
	if !ok {
		return nil, nil
	}
	for _, id := range ids {
		if p, ok := tenantProviders[id]; ok {
			result = append(result, p)
		}
	}
	return result, nil
}
