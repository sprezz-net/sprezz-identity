package port

import (
	"context"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// KeyRekeyStorage is what the rekey command needs of storage: to read the wrapped data encryption key (DEK) and the
// encrypted signing keys of every tenant, and to replace them. It is not part of CryptoStorage, because the servers
// never do any of this: only the command does.
//
// Every write that replaces a DEK names the DEK it replaces, by the nonce it was wrapped with, and returns ErrDEKChanged
// when the tenant has another one by then: a node that creates keys at the same time cannot slip a key sealed with the
// old DEK in after the replacement.
type KeyRekeyStorage interface {
	// GetAllTenants lists every tenant.
	GetAllTenants(ctx context.Context) ([]model.Tenant, error)
	// GetTenantDEK returns the wrapped DEK of a tenant and its nonce; both are empty for a tenant without keys.
	GetTenantDEK(ctx context.Context, tenantUUID uuid.UUID) (encryptedDEK []byte, nonce []byte, err error)
	// GetActiveVerificationKeys returns the public side of the keys that verify, with their state, to count the demoted ones.
	GetActiveVerificationKeys(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error)
	// GetSigningKeysForRekey returns every signing key row of a tenant with its encrypted private key and its nonce:
	// the keys that sign, the staged and the demoted ones, and the retired ones that are still stored.
	GetSigningKeysForRekey(ctx context.Context, tenantUUID uuid.UUID) ([]model.SigningKey, error)
	// RewrapTenantDEK stores a DEK wrapped with another master key, in place of the one wrapped with expectedNonce. The
	// DEK itself is the same, so no signing key changes.
	RewrapTenantDEK(ctx context.Context, tenantUUID uuid.UUID, expectedNonce, encryptedDEK, nonce []byte) error
	// ReplaceTenantDEK stores a new wrapped DEK, in place of the one wrapped with expectedNonce, together with every
	// signing key of the tenant encrypted with it, all in one transaction. resealed must hold exactly the keys the tenant
	// has (by key ID); when it does not, because a key was stored in the meantime, nothing is changed and ErrDEKChanged
	// is returned.
	ReplaceTenantDEK(ctx context.Context, tenantUUID uuid.UUID, expectedNonce, encryptedDEK, nonce []byte, resealed []model.SigningKey) error
	// ReplaceStagedSigningKeys discards the staged keys of a tenant, if it has any, and stages keys in their place, in one
	// transaction. The keys name the DEK they were sealed with in SealedUnder.
	ReplaceStagedSigningKeys(ctx context.Context, tenantUUID uuid.UUID, keys []model.SigningKey) error
	// RetireDemotedSigningKeys stops every demoted key of a tenant from verifying, whatever time it was demoted at. A key
	// that signs or is staged is left alone. It returns how many were retired.
	RetireDemotedSigningKeys(ctx context.Context, tenantUUID uuid.UUID) (int64, error)
}
