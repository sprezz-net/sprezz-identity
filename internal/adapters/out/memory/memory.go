package memory

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

type Storage struct {
	mu      sync.RWMutex
	tenants map[string]*model.Tenant

	// Modernized 3-Table Relational Memory Stores
	applications map[uuid.UUID]*model.Application
	profiles     map[uuid.UUID]*model.ApplicationProfile
	groups       map[uuid.UUID]*model.ApplicationGroup

	// Semantic name lookup index maps to satisfy Name-based queries quickly
	profileNames map[string]uuid.UUID // maps "tenantStr|profileName" -> profileID
	groupNames   map[string]uuid.UUID // maps "tenantStr|groupName" -> groupID

	sessions            map[string]model.AuthorizationCodeSession
	providers           map[string]map[uuid.UUID]model.IdentityProvider
	userProfiles        map[string]*model.UserProfile
	passwordCredentials map[string]*model.PasswordCredential
	identities          map[string]*model.UserIdentity
	interactionSessions map[uuid.UUID]model.InteractionSession
	revokedTokens       map[string]time.Time
	parSessions         map[string]model.PushedAuthorizationRequest
	dpopProofs          map[string]time.Time
	refreshTokens       map[string]model.RefreshToken
	ssoSessions         map[string]model.SSOSession // keyed by hex of the token hash
	federatedSessions   map[string]model.FederatedSession
	partitions          map[string]map[int64]model.Partition
	deks                map[uuid.UUID][]byte
	nonces              map[uuid.UUID][]byte
	signingKeys         map[uuid.UUID][]model.SigningKey
	outboundHandshakes  map[string]model.OutboundHandshakeSession
	appEnv              string
}

func NewStorage(appEnv string) *Storage {
	return &Storage{
		tenants:             make(map[string]*model.Tenant),
		applications:        make(map[uuid.UUID]*model.Application),
		profiles:            make(map[uuid.UUID]*model.ApplicationProfile),
		groups:              make(map[uuid.UUID]*model.ApplicationGroup),
		profileNames:        make(map[string]uuid.UUID),
		groupNames:          make(map[string]uuid.UUID),
		sessions:            make(map[string]model.AuthorizationCodeSession),
		providers:           make(map[string]map[uuid.UUID]model.IdentityProvider),
		userProfiles:        make(map[string]*model.UserProfile),
		passwordCredentials: make(map[string]*model.PasswordCredential),
		identities:          make(map[string]*model.UserIdentity),
		interactionSessions: make(map[uuid.UUID]model.InteractionSession),
		revokedTokens:       make(map[string]time.Time),
		parSessions:         make(map[string]model.PushedAuthorizationRequest),
		dpopProofs:          make(map[string]time.Time),
		refreshTokens:       make(map[string]model.RefreshToken),
		ssoSessions:         make(map[string]model.SSOSession),
		federatedSessions:   make(map[string]model.FederatedSession),
		partitions:          make(map[string]map[int64]model.Partition),
		deks:                make(map[uuid.UUID][]byte),
		nonces:              make(map[uuid.UUID][]byte),
		signingKeys:         make(map[uuid.UUID][]model.SigningKey),
		outboundHandshakes:  make(map[string]model.OutboundHandshakeSession),
		appEnv:              appEnv,
	}
}

// Compile-time type assertions to ensure strict compliance with your new multi-port interfaces.
var _ port.Storage = (*Storage)(nil)
var _ port.CryptoStorage = (*Storage)(nil)
var _ port.KeyRekeyStorage = (*Storage)(nil)
var _ port.AdminStorage = (*Storage)(nil)

// =========================================================================
// PORT.STORAGE INTERFACE IMPLEMENTATION (RUNTIME HOT-PATHS)
// =========================================================================

// InTransaction simulates transactional boundary safety isolation states for the mock memory ecosystem.
func (s *Storage) InTransaction(ctx context.Context, fn func(txRepo port.Storage) error) error {
	// 1. Thread Concurrency Guard: Enforce a master mutual exclusion lock over the base data store maps
	s.mu.Lock()

	// Create an isolated transaction workspace clone by copy-mapping active state pointer references
	txStorage := &Storage{
		appEnv:              s.appEnv,
		tenants:             make(map[string]*model.Tenant, len(s.tenants)),
		applications:        make(map[uuid.UUID]*model.Application, len(s.applications)),
		profiles:            make(map[uuid.UUID]*model.ApplicationProfile, len(s.profiles)),
		groups:              make(map[uuid.UUID]*model.ApplicationGroup, len(s.groups)),
		profileNames:        make(map[string]uuid.UUID, len(s.profileNames)),
		groupNames:          make(map[string]uuid.UUID, len(s.groupNames)),
		sessions:            make(map[string]model.AuthorizationCodeSession, len(s.sessions)),
		providers:           make(map[string]map[uuid.UUID]model.IdentityProvider, len(s.providers)),
		userProfiles:        make(map[string]*model.UserProfile, len(s.userProfiles)),
		passwordCredentials: make(map[string]*model.PasswordCredential, len(s.passwordCredentials)),
		identities:          make(map[string]*model.UserIdentity, len(s.identities)),
		interactionSessions: make(map[uuid.UUID]model.InteractionSession, len(s.interactionSessions)),
		revokedTokens:       make(map[string]time.Time, len(s.revokedTokens)),
		parSessions:         make(map[string]model.PushedAuthorizationRequest, len(s.parSessions)),
		dpopProofs:          make(map[string]time.Time, len(s.dpopProofs)),
		refreshTokens:       make(map[string]model.RefreshToken, len(s.refreshTokens)),
		ssoSessions:         make(map[string]model.SSOSession, len(s.ssoSessions)),
		federatedSessions:   make(map[string]model.FederatedSession, len(s.federatedSessions)),
		partitions:          make(map[string]map[int64]model.Partition, len(s.partitions)),
		deks:                make(map[uuid.UUID][]byte, len(s.deks)),
		nonces:              make(map[uuid.UUID][]byte, len(s.nonces)),
		signingKeys:         make(map[uuid.UUID][]model.SigningKey, len(s.signingKeys)),
		outboundHandshakes:  make(map[string]model.OutboundHandshakeSession, len(s.outboundHandshakes)),
	}

	// 2. Clone active data states to establish an isolated volatile staging sandbox
	for k, v := range s.tenants {
		txStorage.tenants[k] = v
	}
	for k, v := range s.applications {
		txStorage.applications[k] = v
	}
	for k, v := range s.profiles {
		txStorage.profiles[k] = v
	}
	for k, v := range s.groups {
		txStorage.groups[k] = v
	}
	for k, v := range s.profileNames {
		txStorage.profileNames[k] = v
	}
	for k, v := range s.groupNames {
		txStorage.groupNames[k] = v
	}
	for k, v := range s.sessions {
		txStorage.sessions[k] = v
	}
	for k, v := range s.userProfiles {
		txStorage.userProfiles[k] = v
	}
	for k, v := range s.passwordCredentials {
		txStorage.passwordCredentials[k] = v
	}
	for k, v := range s.identities {
		txStorage.identities[k] = v
	}
	for k, v := range s.interactionSessions {
		txStorage.interactionSessions[k] = v
	}
	for k, v := range s.revokedTokens {
		txStorage.revokedTokens[k] = v
	}
	for k, v := range s.parSessions {
		txStorage.parSessions[k] = v
	}
	for k, v := range s.dpopProofs {
		txStorage.dpopProofs[k] = v
	}
	for k, v := range s.refreshTokens {
		txStorage.refreshTokens[k] = v
	}
	for k, v := range s.ssoSessions {
		txStorage.ssoSessions[k] = v
	}
	for k, v := range s.federatedSessions {
		txStorage.federatedSessions[k] = v
	}
	for k, v := range s.deks {
		txStorage.deks[k] = v
	}
	for k, v := range s.nonces {
		txStorage.nonces[k] = v
	}
	for k, v := range s.signingKeys {
		txStorage.signingKeys[k] = v
	}
	for k, v := range s.outboundHandshakes {
		txStorage.outboundHandshakes[k] = v
	}
	for k, v := range s.providers {
		txStorage.providers[k] = make(map[uuid.UUID]model.IdentityProvider, len(v))
		for subK, subV := range v {
			txStorage.providers[k][subK] = subV
		}
	}
	for k, v := range s.partitions {
		txStorage.partitions[k] = make(map[int64]model.Partition, len(v))
		for subK, subV := range v {
			txStorage.partitions[k][subK] = subV
		}
	}

	// Release the parent structure lock temporarily to enable concurrent execution loops inside the function closure
	s.mu.Unlock()

	// 3. Fire the execution callback pass containing your token delivery handshake channel
	err := fn(txStorage)
	if err != nil {
		// ROLLBACK EFFECT: An error is thrown back up the stack.
		// We instantly discard the isolated txStorage workspace maps with zero parent mutations.
		return fmt.Errorf("memory_transaction_rollback_enforced: %w", err)
	}

	// 4. COMMIT PHASE: Delivery pipeline confirmed success. Re-acquire the master structure lock to persist staged changes
	s.mu.Lock()
	defer s.mu.Unlock()

	s.tenants = txStorage.tenants
	s.applications = txStorage.applications
	s.profiles = txStorage.profiles
	s.groups = txStorage.groups
	s.profileNames = txStorage.profileNames
	s.groupNames = txStorage.groupNames
	s.sessions = txStorage.sessions
	s.providers = txStorage.providers
	s.userProfiles = txStorage.userProfiles
	s.passwordCredentials = txStorage.passwordCredentials
	s.identities = txStorage.identities
	s.interactionSessions = txStorage.interactionSessions
	s.revokedTokens = txStorage.revokedTokens
	s.parSessions = txStorage.parSessions
	s.dpopProofs = txStorage.dpopProofs
	s.refreshTokens = txStorage.refreshTokens
	s.ssoSessions = txStorage.ssoSessions
	s.federatedSessions = txStorage.federatedSessions
	s.partitions = txStorage.partitions
	s.deks = txStorage.deks
	s.nonces = txStorage.nonces
	s.signingKeys = txStorage.signingKeys
	s.outboundHandshakes = txStorage.outboundHandshakes

	return nil
}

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

// =========================================================================
// PORT.STORAGE INTERFACE IMPLEMENTATION (SESSION, IDENTITY & CORE AUTH HANDLERS)
// =========================================================================

func (s *Storage) SaveAuthSession(ctx context.Context, session model.AuthorizationCodeSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserves complete tracking metrics including IdentityProvider validations
	s.sessions[session.Code] = session
	return nil
}

func (s *Storage) GetAndConsumeAuthSession(ctx context.Context, tenantID uuid.UUID, code string) (*model.AuthorizationCodeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[code]
	if !ok {
		return nil, fmt.Errorf("session %s: %w", code, port.ErrSessionNotFound)
	}
	if session.TenantID != tenantID {
		return nil, fmt.Errorf("session tenant mismatch: %w", port.ErrSessionNotFound)
	}
	// Resolve the parent provider type dynamically out of the nested tenant matrix maps
	if tenantProviders, exists := s.providers[tenantID.String()]; exists {
		if idp, idpExists := tenantProviders[session.IdentityProviderID]; idpExists {
			// Populate the field transparently mirroring your postgres LEFT JOIN query
			session.IdentityProviderType = idp.IDPType
		}
	}
	delete(s.sessions, code)
	return &session, nil
}

func (s *Storage) SaveInteractionSession(ctx context.Context, session model.InteractionSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.interactionSessions[session.ID] = session
	return nil
}

func (s *Storage) GetAndConsumeInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.interactionSessions[id]
	if !ok {
		return nil, port.ErrInteractionSessionNotFound
	}
	if session.TenantID != tenantID {
		return nil, port.ErrInteractionSessionNotFound
	}
	delete(s.interactionSessions, id)
	return &session, nil
}

func (s *Storage) GetInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.interactionSessions[id]
	if !ok {
		return nil, port.ErrInteractionSessionNotFound
	}
	if session.TenantID != tenantID {
		return nil, port.ErrInteractionSessionNotFound
	}
	return &session, nil
}

func (s *Storage) RevokeToken(ctx context.Context, tokenID string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedTokens[tokenID] = expiresAt
	return nil
}

func (s *Storage) IsTokenRevoked(ctx context.Context, tokenID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	exp, ok := s.revokedTokens[tokenID]
	if !ok {
		return false, nil
	}
	if time.Now().After(exp) {
		return false, nil
	}
	return true, nil
}

func (s *Storage) GetApplicationsLogoutContextByTenant(ctx context.Context, tenantUUID uuid.UUID) ([]model.Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.Application
	for _, app := range s.applications {
		if app.TenantID == tenantUUID && app.IsEnabled {
			group, ok := s.groups[app.GroupID]
			if !ok || !group.IsEnabled {
				continue // Skip if group whitelist layout is deactivated
			}
			profile, ok := s.profiles[app.ProfileID]
			if !ok || !profile.IsEnabled {
				continue // Skip if master profile blueprint is deactivated
			}

			result = append(result, model.Application{
				ID:                    app.ID,
				TenantID:              app.TenantID,
				ClientID:              app.ClientID,
				FrontChannelLogoutURI: group.FrontChannelLogoutURI,
				BackChannelLogoutURI:  group.BackChannelLogoutURI,
				SigningAlgorithm:      profile.SigningAlgorithm,
			})
		}
	}
	return result, nil
}

func (s *Storage) SavePAR(ctx context.Context, req model.PushedAuthorizationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.parSessions[req.RequestURI] = req
	return nil
}

func (s *Storage) GetAndConsumePAR(ctx context.Context, tenantID uuid.UUID, requestURI string) (*model.PushedAuthorizationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.parSessions[requestURI]
	if !ok {
		return nil, fmt.Errorf("pushed authorization request not found")
	}
	if req.TenantID != tenantID {
		return nil, fmt.Errorf("pushed authorization request tenant mismatch")
	}
	delete(s.parSessions, requestURI)
	return &req, nil
}

// ConsumeDPoPProof records the jti of a DPoP proof and reports whether this call did it. The lock makes the check and
// the record one step.
func (s *Storage) ConsumeDPoPProof(ctx context.Context, jti string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.dpopProofs[jti]; ok && time.Now().Before(exp) {
		return false, nil
	}
	s.dpopProofs[jti] = expiresAt
	return true, nil
}

// =========================================================================
// PORT.CRYPTOSTORAGE INTERFACE IMPLEMENTATION (KEY WRAPPERS)
// =========================================================================

func (s *Storage) GetTenantDEK(ctx context.Context, tenantUUID uuid.UUID) ([]byte, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.deks[tenantUUID], s.nonces[tenantUUID], nil
}

func (s *Storage) InsertTenantDEK(ctx context.Context, tenantUUID uuid.UUID, encryptedDEK, nonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.deks[tenantUUID]) > 0 {
		return port.ErrTenantDEKExists
	}
	s.deks[tenantUUID] = encryptedDEK
	s.nonces[tenantUUID] = nonce
	return nil
}

func (s *Storage) GetActiveSigningKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var active []model.SigningKey
	for _, k := range s.signingKeys[tenantUUID] {
		if k.IsActiveSigning {
			active = append(active, k)
		}
	}
	return active, nil
}

// GetActiveVerificationKeys returns every stored key of the tenant, the demoted ones too: they still verify.
func (s *Storage) GetActiveVerificationKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.SigningKey(nil), s.signingKeys[tenantUUID]...), nil
}

// InsertSigningKeys stores keys as the active keys of a tenant, all or none, and refuses a tenant that has an active
// key of one of the algorithms already (the rule the database enforces with a unique index).
func (s *Storage) InsertSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sealedUnderCurrent(tenantUUID, keys); err != nil {
		return err
	}
	return s.appendSigningKeys(tenantUUID, keys)
}

// StageSigningKeys stores keys as the next keys of a tenant: published, verifying, not signing until they activate. A
// tenant with staged keys already is refused, as the database refuses it with a unique index.
func (s *Storage) StageSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sealedUnderCurrent(tenantUUID, keys); err != nil {
		return err
	}
	for _, k := range s.signingKeys[tenantUUID] {
		if k.State() == model.KeyStaged {
			return port.ErrSigningKeyConflict
		}
	}
	for _, k := range keys {
		k.IsActiveSigning, k.SealedUnder = false, nil
		s.signingKeys[tenantUUID] = append(s.signingKeys[tenantUUID], k)
	}
	return nil
}

// ActivateSigningKeys starts signing with the staged keys whose time has come and demotes the keys of the same algorithm
// that signed until now.
func (s *Storage) ActivateSigningKeys(ctx context.Context, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var promoted int64
	for tenantID, keys := range s.signingKeys {
		due := map[string]bool{}
		for _, k := range keys {
			if k.State() == model.KeyStaged && !k.ActivatesAt.After(now) {
				due[k.Algorithm] = true
			}
		}
		for i := range keys {
			switch {
			case keys[i].IsActiveSigning && due[keys[i].Algorithm]:
				keys[i].IsActiveSigning, keys[i].DemotedAt = false, now
			case keys[i].State() == model.KeyStaged && !keys[i].ActivatesAt.After(now):
				keys[i].IsActiveSigning = true
				promoted++
			}
		}
		s.signingKeys[tenantID] = keys
	}
	return promoted, nil
}

// TenantsDueForNextKeys lists the tenants whose signing keys were created at or before activeBefore and that have no
// staged keys.
func (s *Storage) TenantsDueForNextKeys(ctx context.Context, activeBefore time.Time, batch int) ([]uuid.UUID, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var due []uuid.UUID
	for tenantID, keys := range s.signingKeys {
		if len(due) >= batch {
			break
		}
		var newest time.Time
		staged := false
		for _, k := range keys {
			if k.IsActiveSigning && k.CreatedAt.After(newest) {
				newest = k.CreatedAt
			}
			staged = staged || k.State() == model.KeyStaged
		}
		if !newest.IsZero() && !newest.After(activeBefore) && !staged {
			due = append(due, tenantID)
		}
	}
	return due, nil
}

// RetireSigningKeys removes the keys demoted at or before demotedBefore from every tenant: they no longer verify.
func (s *Storage) RetireSigningKeys(ctx context.Context, demotedBefore time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var retired int64
	for tenantID, keys := range s.signingKeys {
		kept := keys[:0:0]
		for _, k := range keys {
			if !k.IsActiveSigning && !k.DemotedAt.IsZero() && !k.DemotedAt.After(demotedBefore) {
				retired++
				continue
			}
			kept = append(kept, k)
		}
		s.signingKeys[tenantID] = kept
	}
	return retired, nil
}

// sealedUnderCurrent refuses keys that were sealed with a data encryption key that is not the tenant's anymore. The
// caller holds the lock.
func (s *Storage) sealedUnderCurrent(tenantUUID uuid.UUID, keys []model.SigningKey) error {
	for _, k := range keys {
		if len(k.SealedUnder) > 0 && !bytes.Equal(k.SealedUnder, s.nonces[tenantUUID]) {
			return port.ErrDEKChanged
		}
	}
	return nil
}

// GetSigningKeysForRekey returns every key stored for the tenant with its encrypted private key.
func (s *Storage) GetSigningKeysForRekey(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.SigningKey(nil), s.signingKeys[tenantUUID]...), nil
}

// RewrapTenantDEK stores a DEK wrapped with another master key, while the stored one is still the one wrapped with
// expectedNonce.
func (s *Storage) RewrapTenantDEK(ctx context.Context, tenantUUID uuid.UUID, expectedNonce, encryptedDEK, nonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !bytes.Equal(s.nonces[tenantUUID], expectedNonce) {
		return port.ErrDEKChanged
	}
	s.deks[tenantUUID], s.nonces[tenantUUID] = encryptedDEK, nonce
	return nil
}

// ReplaceTenantDEK stores a new wrapped DEK and the signing keys encrypted with it in one step. It changes nothing when
// the DEK was replaced meanwhile or the tenant has other keys than the ones given.
func (s *Storage) ReplaceTenantDEK(ctx context.Context, tenantUUID uuid.UUID, expectedNonce, encryptedDEK, nonce []byte, resealed []model.SigningKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !bytes.Equal(s.nonces[tenantUUID], expectedNonce) {
		return port.ErrDEKChanged
	}
	stored := s.signingKeys[tenantUUID]
	if len(stored) != len(resealed) {
		return port.ErrDEKChanged
	}
	byKid := make(map[string]model.SigningKey, len(resealed))
	for _, k := range resealed {
		byKid[k.Kid] = k
	}
	updated := make([]model.SigningKey, 0, len(stored))
	for _, k := range stored {
		fresh, ok := byKid[k.Kid]
		if !ok {
			return port.ErrDEKChanged
		}
		k.RawEncryptedPrivateKey, k.CryptoNonce, k.SealedUnder = fresh.RawEncryptedPrivateKey, fresh.CryptoNonce, nil
		updated = append(updated, k)
	}
	s.signingKeys[tenantUUID] = updated
	s.deks[tenantUUID], s.nonces[tenantUUID] = encryptedDEK, nonce
	return nil
}

// ReplaceStagedSigningKeys discards the staged keys of a tenant and stages keys in their place.
func (s *Storage) ReplaceStagedSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sealedUnderCurrent(tenantUUID, keys); err != nil {
		return err
	}
	kept := make([]model.SigningKey, 0, len(s.signingKeys[tenantUUID])+len(keys))
	for _, k := range s.signingKeys[tenantUUID] {
		if k.State() != model.KeyStaged {
			kept = append(kept, k)
		}
	}
	for _, k := range keys {
		k.IsActiveSigning, k.SealedUnder = false, nil
		kept = append(kept, k)
	}
	s.signingKeys[tenantUUID] = kept
	return nil
}

// RetireDemotedSigningKeys removes the demoted keys of a tenant: they no longer verify.
func (s *Storage) RetireDemotedSigningKeys(ctx context.Context, tenantUUID uuid.UUID) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var retired int64
	kept := make([]model.SigningKey, 0, len(s.signingKeys[tenantUUID]))
	for _, k := range s.signingKeys[tenantUUID] {
		if !k.IsActiveSigning && !k.DemotedAt.IsZero() {
			retired++
			continue
		}
		kept = append(kept, k)
	}
	s.signingKeys[tenantUUID] = kept
	return retired, nil
}

// appendSigningKeys adds keys as active, unless that would give the tenant two active keys of an algorithm. The caller
// holds the lock. Nothing is stored when any key is refused.
func (s *Storage) appendSigningKeys(tenantUUID uuid.UUID, keys []model.SigningKey) error {
	active := map[string]bool{}
	for _, k := range s.signingKeys[tenantUUID] {
		if k.IsActiveSigning {
			active[k.Algorithm] = true
		}
	}
	for _, k := range keys {
		if active[k.Algorithm] {
			return port.ErrSigningKeyConflict
		}
		active[k.Algorithm] = true
	}
	for _, k := range keys {
		k.IsActiveSigning, k.SealedUnder = true, nil
		s.signingKeys[tenantUUID] = append(s.signingKeys[tenantUUID], k)
	}
	return nil
}

// =========================================================================
// NEW TRANSACTIONAL PRUNING PARTITIONS (SECTION 6.3 PORT COMPLIANCE)
// =========================================================================

func (s *Storage) PruneExpiredTokens(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.revokedTokens {
		if now.After(exp) {
			delete(s.revokedTokens, k)
		}
	}
	for k, p := range s.parSessions {
		if now.After(p.ExpiresAt) {
			delete(s.parSessions, k)
		}
	}
	for k, sess := range s.ssoSessions {
		if !sess.ExpiresAt.After(now) || !sess.IdleExpiresAt.After(now) {
			delete(s.ssoSessions, k)
			s.deleteFlowsOfSessionLocked(sess.ID)
		}
	}
	for k, exp := range s.dpopProofs {
		if now.After(exp) {
			delete(s.dpopProofs, k)
		}
	}
	return nil
}

func (s *Storage) PruneExpiredRevokedTokens(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tokenID, exp := range s.revokedTokens {
		if now.After(exp) {
			delete(s.revokedTokens, tokenID)
		}
	}
	return nil
}

func (s *Storage) PruneExpiredAuthSessions(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for code, session := range s.sessions {
		if now.After(session.ExpiresAt) {
			delete(s.sessions, code)
		}
	}
	return nil
}

// Browser SSO sessions, keyed by the hex of the SHA-256 of the cookie secret.
func (s *Storage) SaveSSOSession(_ context.Context, session model.SSOSession, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	session.AMR = append([]string{}, session.AMR...)
	s.ssoSessions[hex.EncodeToString(tokenHash)] = session
	return nil
}

func (s *Storage) GetLiveSSOSession(_ context.Context, tenantID uuid.UUID, tokenHash []byte, now time.Time) (*model.SSOSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	session, ok := s.ssoSessions[hex.EncodeToString(tokenHash)]
	if !ok || session.TenantID != tenantID || !session.ExpiresAt.After(now) || !session.IdleExpiresAt.After(now) {
		return nil, port.ErrSessionNotFound
	}

	session.AMR = append([]string{}, session.AMR...)
	return &session, nil
}

// PromoteSSOSession makes a pending session active under a new token hash, once.
func (s *Storage) PromoteSSOSession(_ context.Context, session model.SSOSession, newTokenHash []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, existing := range s.ssoSessions {
		if existing.ID != session.ID {
			continue
		}
		if existing.TenantID != session.TenantID || existing.PartitionID != session.PartitionID ||
			existing.State != model.SSOSessionPending || !existing.ExpiresAt.After(now) {
			return port.ErrSessionNotFound
		}
		delete(s.ssoSessions, key)
		session.AMR = append([]string{}, session.AMR...)
		s.ssoSessions[hex.EncodeToString(newTokenHash)] = session
		return nil
	}
	return port.ErrSessionNotFound
}

func (s *Storage) TouchSSOSession(_ context.Context, tenantID uuid.UUID, tokenHash []byte, lastSeenAt time.Time, idleExpiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := hex.EncodeToString(tokenHash)
	session, ok := s.ssoSessions[key]
	if !ok || session.TenantID != tenantID || session.State != model.SSOSessionActive {
		return nil
	}
	session.LastSeenAt = lastSeenAt
	session.IdleExpiresAt = idleExpiresAt
	s.ssoSessions[key] = session
	return nil
}

func (s *Storage) DeleteSSOSession(_ context.Context, tenantID uuid.UUID, sessionID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, session := range s.ssoSessions {
		if session.TenantID == tenantID && session.ID == sessionID {
			delete(s.ssoSessions, key)
			s.deleteFlowsOfSessionLocked(sessionID)
		}
	}
	return nil
}

// deleteFlowsOfSessionLocked mirrors ON DELETE CASCADE: the flows of a removed session go with it.
func (s *Storage) deleteFlowsOfSessionLocked(sessionID uuid.UUID) {
	for id, flow := range s.interactionSessions {
		if flow.SessionID == sessionID {
			delete(s.interactionSessions, id)
		}
	}
	for state, handshake := range s.outboundHandshakes {
		if handshake.SessionID == sessionID {
			delete(s.outboundHandshakes, state)
		}
	}
}

func (s *Storage) DeleteSSOSessionsByUser(_ context.Context, tenantID uuid.UUID, userProfileID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, session := range s.ssoSessions {
		if session.TenantID == tenantID && session.UserProfileID == userProfileID {
			delete(s.ssoSessions, key)
		}
	}
	return nil
}

func (s *Storage) PruneExpiredInteractionSessions(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.interactionSessions {
		if now.After(session.ExpiresAt) {
			delete(s.interactionSessions, id)
		}
	}
	return nil
}

// =========================================================================
// PORT.ADMINSTORAGE INTERFACE IMPLEMENTATION (DASHBOARD PATHWAYS)
// =========================================================================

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

/* OLD code */

func (s *Storage) GetAndConsumeOutboundHandshake(ctx context.Context, tenantID uuid.UUID, incomingState string, sessionIDs []uuid.UUID) (*model.OutboundHandshakeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.outboundHandshakes[incomingState]
	if !ok || session.TenantID != tenantID || !slices.Contains(sessionIDs, session.SessionID) {
		return nil, fmt.Errorf("handshake state %s: %w", incomingState, port.ErrSessionNotFound)
	}

	// Destructive single-use protection: immediately erase tracking state to block replay exploits
	delete(s.outboundHandshakes, incomingState)

	clone := session
	return &clone, nil
}

func (s *Storage) SaveOutboundHandshake(ctx context.Context, session model.OutboundHandshakeSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outboundHandshakes[session.ID] = session
	return nil
}

// DecoupleIdentity breaks the relational binding link between an internal user profile
// and an external identity provider token namespace inside your in-memory cluster.
func (s *Storage) DecoupleIdentity(ctx context.Context, userProfileID uuid.UUID, identityProviderID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Reconstruct the matching tracking key mapping layout
	key := fmt.Sprintf("%s|%s", userProfileID.String(), identityProviderID.String())

	if _, ok := s.identities[key]; !ok {
		return port.ErrIdentityNotFound
	}

	delete(s.identities, key)
	return nil
}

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

// GetUserProfilesByTenant lists all administrative user profile entries
// registered under a specific tenant context boundary.
func (s *Storage) GetUserProfilesByTenant(ctx context.Context, tenantID uuid.UUID, partitionID int64) ([]model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var res []model.UserProfile
	for _, p := range s.userProfiles {
		if p.TenantID == tenantID && (partitionID == 0 || p.PartitionID == partitionID) {
			clone := *p
			res = append(res, clone)
		}
	}
	return res, nil
}

// UpdateUserProfile mutates an existing administrative user profile entry
// within the context boundary of a specific tenant.
func (s *Storage) UpdateUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := profile.ID.String()
	existing, ok := s.userProfiles[key]
	if !ok || existing.TenantID != tenantID {
		return port.ErrUserProfileNotFound
	}

	existing.PreferredUsername = profile.PreferredUsername
	existing.Name = profile.Name
	existing.FirstName = profile.FirstName // Preserves split name parameter fields
	existing.LastName = profile.LastName   // Preserves split name parameter fields
	existing.Email = profile.Email
	existing.EmailVerified = profile.EmailVerified
	existing.PartitionID = partitionID
	existing.UpdatedAt = time.Now().UTC()

	return nil
}

func (s *Storage) SaveUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Section 5.3 Collision Check Simulation
	for _, p := range s.userProfiles {
		if p.TenantID == tenantID && p.PartitionID == profile.PartitionID {
			if p.PreferredUsername == profile.PreferredUsername {
				return port.ErrUsernameAlreadyExists
			}
			if profile.Email != "" && p.Email == profile.Email {
				return port.ErrEmailAlreadyExists
			}
		}
	}

	clone := profile
	s.userProfiles[profile.ID.String()] = &clone
	return nil
}

// DeleteUserProfile removes an administrative user profile entry from the persistence mapping.
func (s *Storage) DeleteUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, userID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := userID.String()
	profile, ok := s.userProfiles[key]
	if !ok || profile.TenantID != tenantID {
		return port.ErrUserProfileNotFound
	}

	delete(s.userProfiles, key)
	return nil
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

// GetUserIdentities lists all linked third-party or federated identity mappings
// that belong to a single, specific internal user profile UUID.
func (s *Storage) GetUserIdentities(ctx context.Context, userProfileID uuid.UUID) ([]model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var res []model.UserIdentity
	for _, identity := range s.identities {
		if identity.UserProfileID == userProfileID {
			clone := *identity
			res = append(res, clone)
		}
	}
	return res, nil
}

func (s *Storage) SavePasswordCredential(ctx context.Context, credential model.PasswordCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := fmt.Sprintf("%s|%s", credential.UserProfileID.String(), credential.IdentityProviderID.String())
	s.passwordCredentials[key] = &credential
	return nil
}

func (s *Storage) GetUserProfileByIdentifier(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, identifier string) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, profile := range s.userProfiles {
		if profile.TenantID == tenantID && profile.PartitionID == partitionID && (profile.PreferredUsername == identifier || profile.Email == identifier) {
			clone := *profile
			return &clone, nil
		}
	}
	return nil, port.ErrUserProfileNotFound
}

func (s *Storage) GetUserProfileByID(ctx context.Context, tenantID uuid.UUID, partitionID int64, id uuid.UUID) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	profile, ok := s.userProfiles[id.String()]
	if !ok || profile.TenantID != tenantID {
		return nil, port.ErrUserProfileNotFound
	}
	clone := *profile
	return &clone, nil
}

func (s *Storage) GetPasswordCredentialByProfileID(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) (*model.PasswordCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	credential, ok := s.passwordCredentials[key]
	if !ok {
		return nil, fmt.Errorf("password credential for user %s provider %s: %w", userProfileID, providerID, port.ErrPasswordCredentialNotFound)
	}
	clone := *credential
	return &clone, nil
}

func (s *Storage) UpdatePasswordLockoutState(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID, failedCount int, lastAttempt *time.Time, blockedUntil *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	credential, ok := s.passwordCredentials[key]
	if !ok {
		return fmt.Errorf("password credential for user %s provider %s: %w", userProfileID, providerID, port.ErrPasswordCredentialNotFound)
	}
	credential.FailedVerificationCount = failedCount
	credential.LastVerificationAttempt = lastAttempt
	credential.BlockedUntil = blockedUntil
	return nil
}

func (s *Storage) ResetPasswordCounters(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	credential, ok := s.passwordCredentials[key]
	if !ok {
		return fmt.Errorf("password credential for user %s provider %s: %w", userProfileID, providerID, port.ErrPasswordCredentialNotFound)
	}
	credential.FailedVerificationCount = 0
	credential.BlockedUntil = nil
	return nil
}

func (s *Storage) GetIdentityByProfileAndProvider(ctx context.Context, userProfileID uuid.UUID, providerID uuid.UUID) (*model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s|%s", userProfileID.String(), providerID.String())
	identity, ok := s.identities[key]
	if !ok {
		return nil, fmt.Errorf("identity for user %s provider %s: %w", userProfileID, providerID, port.ErrIdentityNotFound)
	}
	clone := *identity
	return &clone, nil
}

func (s *Storage) GetUserIdentitiesByProfileID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, profileID uuid.UUID) ([]model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.UserIdentity
	for _, ident := range s.identities {
		if ident.UserProfileID == profileID {
			result = append(result, *ident)
		}
	}
	return result, nil
}

func (s *Storage) GetUserIdentityByIdentifier(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, identifier string) (*model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	profile, err := s.GetUserProfileByIdentifier(ctx, tenantID, partitionID, providerID, identifier)
	if err != nil {
		return nil, port.ErrIdentityNotFound
	}

	key := fmt.Sprintf("%s|%s", profile.ID.String(), providerID.String())
	identity, ok := s.identities[key]
	if !ok {
		return nil, port.ErrIdentityNotFound
	}
	clone := *identity
	return &clone, nil
}

func (s *Storage) GetUserIdentityByProviderAndExternalID(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, externalID string) (*model.UserIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, identity := range s.identities {
		if identity.IdentityProviderID == providerID && identity.ExternalIdentityID == externalID {
			clone := *identity
			return &clone, nil
		}
	}
	return nil, port.ErrIdentityNotFound
}

// GetUserProfileByPreferredUsername finds a user of the partition by its username.
func (s *Storage) GetUserProfileByPreferredUsername(ctx context.Context, tenantID uuid.UUID, partitionID int64, username string) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, profile := range s.userProfiles {
		if profile.TenantID == tenantID && profile.PartitionID == partitionID && profile.PreferredUsername == username {
			clone := *profile
			return &clone, nil
		}
	}
	return nil, port.ErrUserProfileNotFound
}

func (s *Storage) FindProfileByEmail(ctx context.Context, tenantID uuid.UUID, partitionID int64, email string) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, profile := range s.userProfiles {
		if profile.TenantID == tenantID && profile.PartitionID == partitionID && profile.Email == email {
			clone := *profile
			return &clone, nil
		}
	}

	return nil, port.ErrUserProfileNotFound
}

func (s *Storage) UpsertUserIdentity(ctx context.Context, tenantID uuid.UUID, partitionID int64, identity model.UserIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s|%s", identity.UserProfileID.String(), identity.IdentityProviderID.String())
	s.identities[key] = &identity
	return nil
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

func (s *Storage) RevokeSession(ctx context.Context, tenantID uuid.UUID, subject string, clientID string) error {
	return nil
}

func (s *Storage) SaveRefreshToken(ctx context.Context, token model.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshTokens[token.TokenID] = token
	return nil
}

func (s *Storage) GetRefreshToken(ctx context.Context, tokenID string) (*model.RefreshToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token, ok := s.refreshTokens[tokenID]
	if !ok {
		return nil, fmt.Errorf("refresh token %s: %w", tokenID, port.ErrSessionNotFound)
	}
	return &token, nil
}

// MarkRefreshTokenUsed marks the token used and reports whether this call did it: a token that is used already is not
// changed again, as the conditional update of the database does it.
func (s *Storage) MarkRefreshTokenUsed(ctx context.Context, tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.refreshTokens[tokenID]
	if !ok {
		return false, fmt.Errorf("refresh token %s: %w", tokenID, port.ErrSessionNotFound)
	}
	if token.IsUsed {
		return false, nil
	}
	token.IsUsed = true
	s.refreshTokens[tokenID] = token
	return true, nil
}

func (s *Storage) RevokeRefreshTokenFamily(ctx context.Context, tokenFamilyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.refreshTokens {
		if v.TokenFamilyID == tokenFamilyID {
			delete(s.refreshTokens, k)
		}
	}
	return nil
}

func (s *Storage) PurgeTenantSessionsAndTokens(ctx context.Context, tenantID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for k, v := range s.sessions {
		if v.TenantID == tenantID {
			delete(s.sessions, k)
		}
	}

	for k, v := range s.refreshTokens {
		if v.TenantID == tenantID {
			delete(s.refreshTokens, k)
		}
	}

	for k, v := range s.ssoSessions {
		if v.TenantID == tenantID {
			delete(s.ssoSessions, k)
		}
	}

	return nil
}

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

// Federated sessions hold the tokens of the upstream provider, keyed by the SSO session they belong to.
func federatedKey(tenantID uuid.UUID, partitionID int64, sessionID string) string {
	return fmt.Sprintf("%s|%d|%s", tenantID, partitionID, sessionID)
}

func (s *Storage) SaveFederatedSession(ctx context.Context, session model.FederatedSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.federatedSessions[federatedKey(session.TenantUUID, session.PartitionID, session.SessionID)] = session
	return nil
}

// GetFederatedSessionByLocalSessionID returns the upstream tokens of an SSO session, or ErrSessionNotFound.
func (s *Storage) GetFederatedSessionByLocalSessionID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, sessionID string) (*model.FederatedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	session, ok := s.federatedSessions[federatedKey(tenantUUID, partitionID, sessionID)]
	if !ok {
		return nil, port.ErrSessionNotFound
	}
	return &session, nil
}

func (s *Storage) FindFederatedSessionByUpstreamSubject(ctx context.Context, tenantUUID uuid.UUID, idpID uuid.UUID, upstreamSub string) (*model.FederatedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, session := range s.federatedSessions {
		if session.TenantUUID == tenantUUID && session.IdentityProviderID == idpID && session.UpstreamSubject == upstreamSub {
			clone := session
			return &clone, nil
		}
	}
	return nil, port.ErrSessionNotFound
}

func (s *Storage) DeleteFederatedSession(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.federatedSessions, federatedKey(tenantUUID, partitionID, sessionID))
	return nil
}

func (s *Storage) PruneExpiredFederatedSessions(ctx context.Context, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var removed int64
	for key, session := range s.federatedSessions {
		if !session.ExpiresAt.After(now) {
			delete(s.federatedSessions, key)
			removed++
		}
	}
	return removed, nil
}

func (s *Storage) GetApplicationsLogoutContextBySession(ctx context.Context, tenantUUID uuid.UUID, sessionID string) ([]model.Application, error) {
	return nil, nil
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

func (s *Storage) GetUserProfileByIDAndPartitionAlias(ctx context.Context, tenantID uuid.UUID, partitionAlias string, id uuid.UUID) (*model.UserProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	profile, ok := s.userProfiles[id.String()]
	if !ok || profile.TenantID != tenantID {
		return nil, port.ErrUserProfileNotFound
	}
	clone := *profile
	return &clone, nil
}

// TrackUserLogin records a successful authentication event atomically in-memory.
// It exactly mimics our atomic SQL upsert by evaluating if a coupling link exists,
// initializing a fresh one if missing, or incrementing the counters on subsequent hits.
func (s *Storage) TrackUserLogin(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 1. Generate the standard map lookup indexing key pattern
	key := fmt.Sprintf("%s|%s", profileID.String(), providerID.String())

	identity, exists := s.identities[key]
	if !exists || identity == nil {
		// Track A: First-Time Coupling -> Instantiate a brand new relation row entry starting at 1
		newIdentity := &model.UserIdentity{
			ID:                 uuid.New(),
			UserProfileID:      profileID,
			IdentityProviderID: providerID,
			ExternalIdentityID: externalSub,
			CoupledAt:          loginTime,
			LoginCount:         1, // Baseline starts at 1
			LastLoginAt:        &loginTime,
		}
		s.identities[key] = newIdentity
		return nil
	}

	// Track B: Subsequent Logins -> Perform clean in-memory property arithmetic updates
	identity.ExternalIdentityID = externalSub
	identity.LoginCount++
	identity.LastLoginAt = &loginTime

	return nil
}

func (s *Storage) RecordClientSessionLink(ctx context.Context, tenantID uuid.UUID, sessionID string, clientID string, associatedAt time.Time) error {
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
