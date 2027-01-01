package service

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// AdminUserService manages users on behalf of console administrators. It is separate from UserProfileService,
// which serves the users themselves and therefore asks for current passwords and similar proofs.
type AdminUserService struct {
	storage      port.Storage
	adminStorage port.AdminStorage
	crypto       port.Crypto
	clock        port.Clock
	profiles     port.UserProfileUseCase
	event        port.Event
}

var _ port.AdminUserUseCase = (*AdminUserService)(nil)

func NewAdminUserService(s port.Storage, as port.AdminStorage, c port.Crypto, cl port.Clock, profiles port.UserProfileUseCase) *AdminUserService {
	return &AdminUserService{storage: s, adminStorage: as, crypto: c, clock: cl, profiles: profiles}
}

// ListUsers returns users ordered by username, then partition, so pages are stable between requests.
func (s *AdminUserService) ListUsers(ctx context.Context, tenantID uuid.UUID, partitionID int64) ([]model.UserProfile, error) {
	ids := []int64{partitionID}
	if partitionID == 0 {
		partitions, err := s.storage.GetPartitions(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("admin_user_service: failed reading partitions: %w", err)
		}
		ids = ids[:0]
		for _, p := range partitions {
			ids = append(ids, p.ID)
		}
	}

	users := []model.UserProfile{}
	for _, id := range ids {
		part, err := s.adminStorage.GetUserProfilesByTenant(ctx, tenantID, id)
		if err != nil {
			return nil, fmt.Errorf("admin_user_service: failed listing users: %w", err)
		}
		users = append(users, part...)
	}
	sort.SliceStable(users, func(i, j int) bool {
		a, b := strings.ToLower(users[i].PreferredUsername), strings.ToLower(users[j].PreferredUsername)
		if a != b {
			return a < b
		}
		return users[i].PartitionID < users[j].PartitionID
	})
	return users, nil
}

// GetUser loads a user with its sign-in methods and the state of its local password.
func (s *AdminUserService) GetUser(ctx context.Context, tenantID uuid.UUID, partitionID int64, id uuid.UUID) (*port.UserDetail, error) {
	user, err := s.storage.GetUserProfileByID(ctx, tenantID, partitionID, id)
	if err != nil {
		return nil, err
	}
	providers, err := s.storage.GetIdentityProviders(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("admin_user_service: failed reading providers: %w", err)
	}
	identities, err := s.storage.GetUserIdentitiesByProfileID(ctx, tenantID, partitionID, id)
	if err != nil {
		return nil, fmt.Errorf("admin_user_service: failed reading sign-in methods: %w", err)
	}

	detail := &port.UserDetail{User: *user, Links: linksFor(identities, providers)}
	if local := localProviderOf(providers, partitionID); local != nil {
		s.fillPasswordState(ctx, detail, local.ID)
	}
	return detail, nil
}

func linksFor(identities []model.UserIdentity, providers []model.IdentityProvider) []port.UserLink {
	byID := make(map[uuid.UUID]model.IdentityProvider, len(providers))
	for _, p := range providers {
		byID[p.ID] = p
	}
	links := make([]port.UserLink, 0, len(identities))
	for _, ident := range identities {
		p := byID[ident.IdentityProviderID]
		links = append(links, port.UserLink{Identity: ident, ProviderName: p.Name, ProviderAlias: p.Alias, ProviderType: p.IDPType})
	}
	sort.SliceStable(links, func(i, j int) bool { return links[i].ProviderName < links[j].ProviderName })
	return links
}

func localProviderOf(providers []model.IdentityProvider, partitionID int64) *model.IdentityProvider {
	for i := range providers {
		if providers[i].IDPType == model.UsernamePasswordIDPType && providers[i].PartitionID == partitionID {
			return &providers[i]
		}
	}
	return nil
}

func (s *AdminUserService) fillPasswordState(ctx context.Context, d *port.UserDetail, providerID uuid.UUID) {
	cred, err := s.storage.GetPasswordCredentialByProfileID(ctx, d.User.TenantID, d.User.PartitionID, d.User.ID, providerID)
	if err != nil {
		return
	}
	d.HasPassword = true
	if cred.IsBlocked(s.clock.Now()) {
		d.Locked, d.BlockedUntil = true, cred.BlockedUntil
	}
}

// CreateUser adds a user to a partition. The partition must have a local accounts provider, because that is where
// the password and the first sign-in method live.
func (s *AdminUserService) CreateUser(ctx context.Context, cmd port.CreateUserCommand) (*model.UserProfile, error) {
	tenant, err := s.authorize(ctx, cmd.Actor, cmd.TenantID)
	if err != nil {
		return nil, err
	}
	profile := model.UserProfile{
		TenantID: cmd.TenantID, PartitionID: cmd.PartitionID,
		PreferredUsername: strings.TrimSpace(cmd.Username),
		FirstName:         strings.TrimSpace(cmd.FirstName), LastName: strings.TrimSpace(cmd.LastName),
		Email: strings.TrimSpace(cmd.Email),
	}
	verr := validateUserProfile(profile)
	if cmd.Password != "" {
		for field, msg := range validateNewPassword(cmd.Password).Fields {
			verr.Add(field, msg)
		}
	}
	if verr.HasErrors() {
		return nil, verr
	}

	providers, err := s.storage.GetIdentityProviders(ctx, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("admin_user_service: failed reading providers: %w", err)
	}
	local := localProviderOf(providers, cmd.PartitionID)
	if local == nil {
		verr.Add("partition_id", "this partition has no local accounts provider")
		return nil, verr
	}
	if err := s.checkUnique(ctx, profile); err != nil {
		return nil, err
	}

	state := model.LifecycleActivated
	if cmd.Password == "" {
		state = model.LifecycleCreated
	}
	created, err := s.profiles.CreateUserProfile(ctx, port.CreateUserProfileCommand{
		TenantID: cmd.TenantID, PartitionID: cmd.PartitionID, IdentityProviderID: local.ID,
		Username: profile.PreferredUsername, Email: profile.Email, EmailVerified: cmd.EmailVerified,
		FirstName: profile.FirstName, LastName: profile.LastName, Password: cmd.Password,
		LifecycleState: state, CreatedAt: s.clock.Now(),
	})
	if err != nil {
		return nil, fmt.Errorf("admin_user_service: failed creating user: %w", err)
	}
	change := userChange(model.AdminUserCreatedEvent, tenant, cmd.Actor, *created)
	change.details["lifecycle_state"] = string(created.LifecycleState)
	change.details["can_sign_in"] = strconv.FormatBool(cmd.Password != "") // whether a way in was set, never what it is (a key that says "password" is dropped by the sanitizer)
	publishAdminChange(ctx, s.event, change)
	return created, nil
}
