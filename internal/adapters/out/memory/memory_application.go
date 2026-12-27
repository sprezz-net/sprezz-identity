package memory

import (
	"context"
	"fmt"
	"sort"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

func (s *Storage) RegisterApplication(ctx context.Context, app model.Application) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Enforce fail-secure UNIQUE constraint validation on client_id boundaries
	for _, existing := range s.applications {
		if existing.ClientID == app.ClientID && existing.TenantID == app.TenantID {
			return fmt.Errorf("repository: client_id already exists")
		}
	}

	clone := app
	s.applications[app.ID] = &clone
	return nil
}

func (s *Storage) GetApplicationByClientID(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var targetApp *model.Application
	for _, app := range s.applications {
		if app.ClientID == clientID && app.TenantID == tenantUUID {
			targetApp = app
			break
		}
	}

	if targetApp == nil {
		return nil, nil, nil, port.ErrApplicationNotFound
	}

	profile, ok := s.profiles[targetApp.ProfileID]
	if !ok {
		return nil, nil, nil, port.ErrProfileNotFound
	}

	group, ok := s.groups[targetApp.GroupID]
	if !ok {
		return nil, nil, nil, port.ErrGroupNotFound
	}

	appClone := *targetApp
	profileClone := *profile
	groupClone := *group

	return &appClone, &profileClone, &groupClone, nil
}

func (s *Storage) GetProfileByName(ctx context.Context, tenantUUID uuid.UUID, name string) (*model.ApplicationProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s|%s", tenantUUID.String(), name)
	id, ok := s.profileNames[key]
	if !ok {
		return nil, port.ErrProfileNotFound
	}

	profile, ok := s.profiles[id]
	if !ok {
		return nil, port.ErrProfileNotFound
	}

	clone := *profile
	return &clone, nil
}

func (s *Storage) GetGroupByName(ctx context.Context, tenantUUID uuid.UUID, name string) (*model.ApplicationGroup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s|%s", tenantUUID.String(), name)
	id, ok := s.groupNames[key]
	if !ok {
		return nil, port.ErrGroupNotFound
	}

	group, ok := s.groups[id]
	if !ok {
		return nil, port.ErrGroupNotFound
	}

	clone := *group
	return &clone, nil
}

func (s *Storage) GetDynamicApplicationsSummary(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.ApplicationSummary
	for _, app := range s.applications {
		if app.TenantID == tenantUUID && app.IsDynamic {
			profile := s.profiles[app.ProfileID]
			group := s.groups[app.GroupID]

			result = append(result, model.ApplicationSummary{
				ID:              app.ID,
				ClientID:        app.ClientID,
				ApplicationName: app.ApplicationName,
				IsEnabled:       app.IsEnabled,
				IsDynamic:       true,
				CreatedAt:       app.CreatedAt,
				UpdatedAt:       app.UpdatedAt,
				LastUsedAt:      app.LastUsedAt,
				ProfileID:       app.ProfileID,
				ProfileName:     profile.ProfileName,
				GroupID:         app.GroupID,
				GroupName:       group.GroupName,
			})
		}
	}
	return result, nil
}

func (s *Storage) GetStaticApplicationsSummary(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.ApplicationSummary
	for _, app := range s.applications {
		if app.TenantID == tenantUUID && !app.IsDynamic {
			profile := s.profiles[app.ProfileID]
			group := s.groups[app.GroupID]

			result = append(result, model.ApplicationSummary{
				ID:              app.ID,
				ClientID:        app.ClientID,
				ApplicationName: app.ApplicationName,
				IsEnabled:       app.IsEnabled,
				IsDynamic:       false,
				CreatedAt:       app.CreatedAt,
				UpdatedAt:       app.UpdatedAt,
				LastUsedAt:      app.LastUsedAt,
				ProfileID:       app.ProfileID,
				ProfileName:     profile.ProfileName,
				GroupID:         app.GroupID,
				GroupName:       group.GroupName,
			})
		}
	}
	return result, nil
}

// CreateApplicationProfile registers a central configuration blueprint template in memory.
func (s *Storage) CreateApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Safety check: Assert that the incoming model context matches the tenancy perimeter
	if profile.TenantID != tenantUUID {
		return fmt.Errorf("repository: tenant UUID mismatch during profile creation")
	}

	clone := profile
	clone.TenantID = tenantUUID
	s.profiles[profile.ID] = &clone

	nameKey := fmt.Sprintf("%s|%s", tenantUUID.String(), profile.ProfileName)
	s.profileNames[nameKey] = profile.ID
	return nil
}

// CreateApplicationGroup registers an authorization group constraint boundary in memory.
func (s *Storage) CreateApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, group model.ApplicationGroup) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Safety check: Assert that the incoming model context matches the tenancy perimeter
	if group.TenantID != tenantUUID {
		return fmt.Errorf("repository: tenant UUID mismatch during group creation")
	}

	clone := group
	clone.TenantID = tenantUUID
	s.groups[group.ID] = &clone

	nameKey := fmt.Sprintf("%s|%s", tenantUUID.String(), group.GroupName)
	s.groupNames[nameKey] = group.ID
	return nil
}

// CreateApplication provisions a core decoupled application instance node in memory.
func (s *Storage) CreateApplication(ctx context.Context, tenantUUID uuid.UUID, app model.Application) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if app.TenantID != tenantUUID {
		return fmt.Errorf("repository: tenant UUID mismatch during application creation")
	}

	for _, existing := range s.applications {
		if existing.ClientID == app.ClientID && existing.TenantID == tenantUUID {
			return fmt.Errorf("repository: client_id already exists for this tenant")
		}
	}

	clone := app
	clone.TenantID = tenantUUID
	s.applications[app.ID] = &clone
	return nil
}

func (s *Storage) UpdateApplication(ctx context.Context, tenantUUID uuid.UUID, clientID string, app model.Application) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var target *model.Application
	for _, existing := range s.applications {
		if existing.ClientID == clientID && existing.TenantID == tenantUUID {
			target = existing
			break
		}
	}

	if target == nil {
		return port.ErrApplicationNotFound
	}

	target.ApplicationName = app.ApplicationName
	target.IsEnabled = app.IsEnabled
	target.ProfileID = app.ProfileID
	target.GroupID = app.GroupID
	target.UpdatedAt = time.Now().UTC() // Simulates database trigger bump
	return nil
}

// DeleteApplication removes a core application instance from memory based on tenant and client IDs.
func (s *Storage) DeleteApplication(ctx context.Context, tenantUUID uuid.UUID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var targetID uuid.UUID
	found := false

	// Scan memory map cache for matching business properties
	for id, app := range s.applications {
		if app.ClientID == clientID && app.TenantID == tenantUUID {
			targetID = id
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("repository: application not found for deletion")
	}

	// Evict the record node safely
	delete(s.applications, targetID)
	return nil
}

func (s *Storage) UpdateApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, group model.ApplicationGroup) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.groups[group.ID]
	if !ok || existing.TenantID != tenantUUID {
		return port.ErrGroupNotFound
	}
	delete(s.groupNames, fmt.Sprintf("%s|%s", tenantUUID.String(), existing.GroupName))
	clone := group
	clone.TenantID = tenantUUID
	clone.IsSystem = existing.IsSystem
	clone.CreatedAt = existing.CreatedAt
	s.groups[group.ID] = &clone
	s.groupNames[fmt.Sprintf("%s|%s", tenantUUID.String(), group.GroupName)] = group.ID
	return nil
}

func (s *Storage) UpdateApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.profiles[profile.ID]
	if !ok || existing.TenantID != tenantUUID {
		return port.ErrProfileNotFound
	}
	delete(s.profileNames, fmt.Sprintf("%s|%s", tenantUUID.String(), existing.ProfileName))
	clone := profile
	clone.TenantID = tenantUUID
	clone.IsSystem = existing.IsSystem
	clone.CreatedAt = existing.CreatedAt
	s.profiles[profile.ID] = &clone
	s.profileNames[fmt.Sprintf("%s|%s", tenantUUID.String(), profile.ProfileName)] = profile.ID
	return nil
}

func (s *Storage) GetApplicationProfiles(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := []model.ApplicationProfile{}
	for _, p := range s.profiles {
		if p.TenantID == tenantUUID {
			list = append(list, *p)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ProfileName < list[j].ProfileName })
	return list, nil
}

func (s *Storage) GetApplicationGroups(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationGroup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := []model.ApplicationGroup{}
	for _, g := range s.groups {
		if g.TenantID == tenantUUID {
			list = append(list, *g)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].GroupName < list[j].GroupName })
	return list, nil
}

func (s *Storage) GetApplicationProfileByID(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	p, ok := s.profiles[id]
	if !ok || p.TenantID != tenantUUID {
		return nil, port.ErrProfileNotFound
	}
	clone := *p
	return &clone, nil
}

func (s *Storage) GetApplicationGroupByID(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	g, ok := s.groups[id]
	if !ok || g.TenantID != tenantUUID {
		return nil, port.ErrGroupNotFound
	}
	clone := *g
	return &clone, nil
}

// GetApplicationsByGroup lists the applications bound to one authorization group.
func (s *Storage) GetApplicationsByGroup(ctx context.Context, tenantUUID uuid.UUID, groupID uuid.UUID) ([]model.ApplicationSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summariesWhere(tenantUUID, func(a *model.Application) bool { return a.GroupID == groupID }), nil
}

// GetApplicationsByProfile lists the applications bound to one security profile.
func (s *Storage) GetApplicationsByProfile(ctx context.Context, tenantUUID uuid.UUID, profileID uuid.UUID) ([]model.ApplicationSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summariesWhere(tenantUUID, func(a *model.Application) bool { return a.ProfileID == profileID }), nil
}

// summariesWhere projects matching applications; the caller must hold the read lock.
func (s *Storage) summariesWhere(tenantUUID uuid.UUID, match func(*model.Application) bool) []model.ApplicationSummary {
	result := []model.ApplicationSummary{}
	for _, a := range s.applications {
		if a.TenantID != tenantUUID || !match(a) {
			continue
		}
		summary := model.ApplicationSummary{
			ID: a.ID, ClientID: a.ClientID, ApplicationName: a.ApplicationName, IsEnabled: a.IsEnabled, IsDynamic: a.IsDynamic,
			CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt, LastUsedAt: a.LastUsedAt, ProfileID: a.ProfileID, GroupID: a.GroupID,
		}
		if p, ok := s.profiles[a.ProfileID]; ok {
			summary.ProfileName = p.ProfileName
		}
		if g, ok := s.groups[a.GroupID]; ok {
			summary.GroupName = g.GroupName
		}
		result = append(result, summary)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ApplicationName < result[j].ApplicationName })
	return result
}

// DeleteApplicationGroup removes a non-system group that no application references.
func (s *Storage) DeleteApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.groups[id]
	if !ok || g.TenantID != tenantUUID || g.IsSystem {
		return port.ErrGroupNotFound
	}
	for _, a := range s.applications {
		if a.GroupID == id {
			return port.ErrInUse
		}
	}
	delete(s.groupNames, fmt.Sprintf("%s|%s", tenantUUID.String(), g.GroupName))
	delete(s.groups, id)
	return nil
}

// DeleteApplicationGroupWithApplications removes a group by name and the applications bound to it.
func (s *Storage) DeleteApplicationGroupWithApplications(ctx context.Context, tenantUUID uuid.UUID, groupName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", tenantUUID.String(), groupName)
	id, ok := s.groupNames[key]
	if !ok {
		return nil
	}
	for appID, a := range s.applications {
		if a.GroupID == id && a.TenantID == tenantUUID {
			delete(s.applications, appID)
		}
	}
	delete(s.groupNames, key)
	delete(s.groups, id)
	return nil
}

// DeleteApplicationProfile removes a non-system profile that no application references.
func (s *Storage) DeleteApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	p, ok := s.profiles[id]
	if !ok || p.TenantID != tenantUUID || p.IsSystem {
		return port.ErrProfileNotFound
	}
	for _, a := range s.applications {
		if a.ProfileID == id {
			return port.ErrInUse
		}
	}
	delete(s.profileNames, fmt.Sprintf("%s|%s", tenantUUID.String(), p.ProfileName))
	delete(s.profiles, id)
	return nil
}
