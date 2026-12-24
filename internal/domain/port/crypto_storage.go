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
	// RotateSigningKeys demotes the active signing keys of a tenant to verification-only, dated demotedAt, and stores
	// keys as the new active ones, in one transaction: a failure leaves the tenant with the keys it had.
	RotateSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey, demotedAt time.Time) error
	// RetireSigningKeys stops the keys of every tenant that were demoted at or before demotedBefore from verifying, so
	// they leave the published key sets. A key that still signs is never retired. It returns how many were retired.
	RetireSigningKeys(ctx context.Context, demotedBefore time.Time) (int64, error)
}
