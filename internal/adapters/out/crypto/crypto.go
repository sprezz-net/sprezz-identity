package crypto

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/pkg/masterkey"

	"github.com/google/uuid"
)

type tenantKeyring struct {
	ActiveKids map[model.SignatureAlgorithm]string
	Keys       map[string]any
	JWKS       []map[string]any
}

type Storage interface {
	port.CryptoStorage
	ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error)
	ResolveTenantByUUID(ctx context.Context, tenantID uuid.UUID) (*model.Tenant, error)
}

type JWTSigner struct {
	mu             sync.RWMutex
	keyrings       map[string]*tenantKeyring
	flatPublicKeys map[string]any // OPTIMIZED: High-performance O(1) global verification lookup table
	storage        Storage
	clock          port.Clock
	httpClient     *http.Client
	masterKey      []byte
	// previousMasterKey is the key SPREZZ_MASTER_KEY replaces, set while the data encryption keys are being wrapped with
	// the new one. It only opens wrapped keys: nothing is ever wrapped with it. Nil when there is none.
	previousMasterKey []byte
	previousWarned    sync.Once
	adminDomain       string
	appEnv            string
	// event is where key rotations are published. Nil means they are not.
	event port.Event

	// dummyHash is made once, with the parameters of HashCredential, the first time it is needed.
	dummyOnce sync.Once
	dummyHash string

	// hashSlots bounds how many Argon2id computations run at once. Each takes 64 MiB, so unbounded parallelism is a way to
	// exhaust the memory of the node. The bound is per node: it protects this node's own memory.
	hashSlots chan struct{}
	hashWait  time.Duration
}

type JWKSEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Crv string `json:"crv,omitempty"`
}

type JWKSCluster struct {
	Keys []JWKSEntry `json:"keys"`
}

// Ensure JWTSigner strictly satisfies port.Crypto at compile time.
var _ port.Crypto = (*JWTSigner)(nil)

// Option changes how NewJWTSigner builds the signer.
type Option func(*JWTSigner) error

// WithAudit gives the signer the place where the rotation of signing keys is published as audit events.
func WithAudit(e port.Event) Option {
	return func(s *JWTSigner) error {
		s.event = e
		return nil
	}
}

// WithPreviousMasterKey gives the signer the key that SPREZZ_MASTER_KEY replaces (SPREZZ_MASTER_KEY_PREVIOUS), in the
// same format. A wrapped data encryption key that the master key does not open is tried with it, so nodes that run the
// new key and nodes that run the old one can share a database while the keys are wrapped again. An empty value means
// there is no previous key.
func WithPreviousMasterKey(value string) Option {
	return func(s *JWTSigner) error {
		previous, err := masterkey.ParsePrevious(value, s.masterKey)
		if err != nil {
			return err
		}
		s.previousMasterKey = previous
		return nil
	}
}

func NewJWTSigner(storage Storage, cl port.Clock, httpClient *http.Client, masterKey string, adminDomain string, appEnv string, opts ...Option) (*JWTSigner, error) {
	// The master key is a 32-byte AES-256 key that names its encoding with a prefix (hex: or base64:). The same check
	// runs when the configuration is loaded, so a bad key is refused before anything else starts.
	decodedBytes, err := masterkey.Parse(masterKey)
	if err != nil {
		return nil, err
	}
	if adminDomain == "" {
		return nil, errors.New("crypto_init: admin_tenant_domain must be explicitly provided")
	}

	signer := &JWTSigner{
		hashSlots:      make(chan struct{}, DefaultHashConcurrency()),
		hashWait:       DefaultHashWait,
		keyrings:       make(map[string]*tenantKeyring),
		flatPublicKeys: make(map[string]any),
		storage:        storage,
		clock:          cl,
		httpClient:     httpClient,
		masterKey:      decodedBytes,
		adminDomain:    adminDomain,
		appEnv:         appEnv,
	}
	for _, opt := range opts {
		if err := opt(signer); err != nil {
			return nil, err
		}
	}
	return signer, nil
}
