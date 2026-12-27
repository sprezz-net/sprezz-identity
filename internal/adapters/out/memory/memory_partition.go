package memory

import (
	"context"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

func (s *Storage) GetPartitions(ctx context.Context, tenantID uuid.UUID) ([]model.Partition, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	parts, ok := s.partitions[tenantID.String()]
	if !ok {
		return []model.Partition{}, nil
	}

	res := make([]model.Partition, 0, len(parts))
	for _, p := range parts {
		res = append(res, p)
	}
	return res, nil
}

func (s *Storage) GetPartitionByAlias(ctx context.Context, tenantID uuid.UUID, alias string) (*model.Partition, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	parts, ok := s.partitions[tenantID.String()]
	if !ok {
		return nil, port.ErrPartitionNotFound
	}

	for _, p := range parts {
		if p.AliasName == alias {
			return &p, nil
		}
	}
	return nil, port.ErrPartitionNotFound
}

func (s *Storage) CreatePartition(ctx context.Context, tenantID uuid.UUID, name, aliasName string) (*model.Partition, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.partitions[tenantID.String()]; !ok {
		s.partitions[tenantID.String()] = make(map[int64]model.Partition)
	}

	for _, existing := range s.partitions[tenantID.String()] {
		if existing.AliasName == aliasName {
			return nil, fmt.Errorf("create partition: alias %q is already used by a partition of the tenant", aliasName)
		}
	}
	id := int64(len(s.partitions[tenantID.String()]) + 1)
	p := model.Partition{
		ID:        id,
		TenantID:  tenantID,
		Name:      name,
		AliasName: aliasName,
	}
	s.partitions[tenantID.String()][id] = p
	return &p, nil
}

func (s *Storage) GetPartitionByID(ctx context.Context, tenantID uuid.UUID, partitionID int64) (*model.Partition, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	parts, ok := s.partitions[tenantID.String()]
	if !ok {
		return nil, port.ErrPartitionNotFound
	}
	p, ok := parts[partitionID]
	if !ok {
		return nil, port.ErrPartitionNotFound
	}
	clone := p
	return &clone, nil
}
