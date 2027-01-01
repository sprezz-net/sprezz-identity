package memory

import (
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
	clientSessions      map[string]time.Time // "tenant|session|client" -> when the client joined the session
	auditEvents         map[uuid.UUID]port.AuditEvent
	appEnv              string

	// inTx is true for the copy of the store that a transaction works on: a transaction started on it is the same one.
	inTx bool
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
		clientSessions:      make(map[string]time.Time),
		auditEvents:         make(map[uuid.UUID]port.AuditEvent),
		appEnv:              appEnv,
	}
}

// Compile-time type assertions to ensure strict compliance with your new multi-port interfaces.

// Compile-time type assertions to ensure the adapter satisfies every port it is used for.
var (
	_ port.Storage         = (*Storage)(nil)
	_ port.CryptoStorage   = (*Storage)(nil)
	_ port.KeyRekeyStorage = (*Storage)(nil)
	_ port.AdminStorage    = (*Storage)(nil)
)
