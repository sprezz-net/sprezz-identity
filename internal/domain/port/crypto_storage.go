package port

import (
	"context"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

type CryptoStorage interface {
	GetTenantDEK(ctx context.Context, tenantUUID uuid.UUID) (encryptedDEK []byte, nonce []byte, err error)
	// InsertTenantDEK stores the data encryption key of a tenant, only while it has none. When it has one already the
	// stored key stays and ErrTenantDEKExists is returned: nodes that start together all try, and the first one wins.
	InsertTenantDEK(ctx context.Context, tenantUUID uuid.UUID, encryptedDEK, nonce []byte) error
	GetActiveSigningKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error)
	GetActiveVerificationKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error)
	// InsertSigningKeys stores keys as the active signing and verification keys of a tenant, all or none. It returns
	// ErrSigningKeyConflict, and stores nothing, when the tenant has an active signing key of one of the algorithms.
	// Each key carries its public JWK, its encrypted private key and the nonce.
	InsertSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error
	// StageSigningKeys stores keys as the next keys of a tenant: they are published and verify, and they do not sign
	// until their ActivatesAt. It returns ErrSigningKeyConflict, and stores nothing, when the tenant has staged keys
	// already (the first node to stage wins).
	StageSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error
	// ActivateSigningKeys makes the staged keys whose ActivatesAt has come sign, and demotes the keys of the same
	// algorithm that signed until now, dated now, in one transaction. It returns how many keys started signing. Running
	// it again, or on another node, finds nothing left to do.
	ActivateSigningKeys(ctx context.Context, now time.Time) (int64, error)
	// TenantsDueForNextKeys lists, up to batch of them, the tenants whose keys that sign were created at or before
	// activeBefore and that have no staged keys: the ones whose successors are to be created.
	TenantsDueForNextKeys(ctx context.Context, activeBefore time.Time, batch int) ([]uuid.UUID, error)
	// RetireSigningKeys stops the keys of every tenant that were demoted at or before demotedBefore from verifying, so
	// they leave the published key sets. A key that still signs is never retired. It returns how many were retired.
	RetireSigningKeys(ctx context.Context, demotedBefore time.Time) (int64, error)
}
