package crypto

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// rekeyDEK wraps the data encryption key of a tenant with the master key, or replaces it, as the options say. It starts
// over when another writer replaced the key meanwhile. It reports whether the tenant has a key at all.
func (r *Rekeyer) rekeyDEK(ctx context.Context, tenantID uuid.UUID, opts port.RekeyOptions, result *port.TenantRekey) (bool, error) {
	for range maxRekeyAttempts {
		found, err := r.rekeyDEKOnce(ctx, tenantID, opts, result)
		if !errors.Is(err, port.ErrDEKChanged) {
			return found, err
		}
	}
	return true, fmt.Errorf("the data encryption key keeps being replaced by another writer: %w", port.ErrDEKChanged)
}

func (r *Rekeyer) rekeyDEKOnce(ctx context.Context, tenantID uuid.UUID, opts port.RekeyOptions, result *port.TenantRekey) (bool, error) {
	dek, previous, found, err := r.currentDEK(ctx, tenantID)
	if err != nil || !found {
		return found, err
	}
	*result = port.TenantRekey{Domain: result.Domain, WrappedWithPrevious: previous}
	switch {
	case opts.RotateDEKs:
		return true, r.rotateDEK(ctx, tenantID, dek, opts.Apply, result)
	case previous:
		return true, r.rewrapDEK(ctx, tenantID, dek, opts.Apply, result)
	default:
		result.Note = "the data encryption key is wrapped with SPREZZ_MASTER_KEY already"
		return true, nil
	}
}

// rewrapDEK wraps the same data encryption key with the master key. No signing key changes.
func (r *Rekeyer) rewrapDEK(ctx context.Context, tenantID uuid.UUID, dek tenantKey, apply bool, result *port.TenantRekey) error {
	result.Rewrapped = true
	if !apply {
		return nil
	}
	wrapped, nonce, err := r.signer.encryptDEK(dek.key)
	if err != nil {
		return fmt.Errorf("wrap the data encryption key: %w", err)
	}
	return r.storage.RewrapTenantDEK(ctx, tenantID, dek.nonce, wrapped, nonce)
}

// rotateDEK gives the tenant a new data encryption key, wrapped with the master key, and encrypts every signing key row
// of the tenant with it, in one step in storage. Without apply it does everything but the write, so a dry run proves that
// every key can be read.
func (r *Rekeyer) rotateDEK(ctx context.Context, tenantID uuid.UUID, old tenantKey, apply bool, result *port.TenantRekey) error {
	keys, err := r.storage.GetSigningKeysForRekey(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("read the signing keys: %w", err)
	}
	newDEK := make([]byte, 32)
	if _, err := rand.Read(newDEK); err != nil {
		return fmt.Errorf("generate a data encryption key: %w", err)
	}
	defer clear(newDEK)
	resealed, err := r.resealKeys(keys, old.key, newDEK)
	if err != nil {
		return err
	}
	result.DEKRotated, result.KeysResealed = true, len(resealed)
	if !apply {
		return nil
	}
	wrapped, nonce, err := r.signer.encryptDEK(newDEK)
	if err != nil {
		return fmt.Errorf("wrap the new data encryption key: %w", err)
	}
	return r.storage.ReplaceTenantDEK(ctx, tenantID, old.nonce, wrapped, nonce, resealed)
}

// resealKeys decrypts the private key of every key with the old data encryption key and encrypts it with the new one.
func (r *Rekeyer) resealKeys(keys []model.SigningKey, oldDEK, newDEK []byte) ([]model.SigningKey, error) {
	resealed := make([]model.SigningKey, 0, len(keys))
	for _, k := range keys {
		plain, err := r.signer.decrypt(k.RawEncryptedPrivateKey, oldDEK, k.CryptoNonce)
		if err != nil {
			return nil, fmt.Errorf("%w %s: %w", errDecryptKey, k.Kid, err)
		}
		ciphertext, nonce, err := r.signer.encrypt(plain, newDEK)
		clear(plain)
		if err != nil {
			return nil, fmt.Errorf("encrypt the private key %s: %w", k.Kid, err)
		}
		resealed = append(resealed, model.SigningKey{Kid: k.Kid, Algorithm: k.Algorithm, RawEncryptedPrivateKey: ciphertext, CryptoNonce: nonce})
	}
	return resealed, nil
}

// stageNewKeys stages the next signing keys of a tenant now, whatever the age of the keys that sign: they are published
// at once and sign after the lead time. Keys that were staged already are replaced.
func (r *Rekeyer) stageNewKeys(ctx context.Context, tenant model.Tenant, opts port.RekeyOptions, result *port.TenantRekey) error {
	if !opts.Apply {
		result.KeysStaged = len(model.SupportedSignatureAlgorithms())
		return nil
	}
	activatesAt := r.signer.clock.Now().Add(opts.LeadTime)
	for range maxRekeyAttempts {
		staged, err := r.stageOnce(ctx, tenant, activatesAt)
		if !errors.Is(err, port.ErrDEKChanged) {
			result.KeysStaged = staged
			return err
		}
	}
	return fmt.Errorf("the data encryption key keeps being replaced by another writer: %w", port.ErrDEKChanged)
}

// stageOnce reads the data encryption key, seals the next keys with it and stages them. It returns how many it staged.
func (r *Rekeyer) stageOnce(ctx context.Context, tenant model.Tenant, activatesAt time.Time) (int, error) {
	dek, _, found, err := r.currentDEK(ctx, tenant.ID)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("the tenant has no data encryption key")
	}
	records, err := r.signer.stagedKeys(tenant.Domain, dek, activatesAt)
	if err != nil {
		return 0, err
	}
	if err := r.storage.ReplaceStagedSigningKeys(ctx, tenant.ID, records); err != nil {
		return 0, err
	}
	return len(records), nil
}

// retireDemoted stops the demoted keys of a tenant from verifying, now. Without apply it counts them.
func (r *Rekeyer) retireDemoted(ctx context.Context, tenantID uuid.UUID, opts port.RekeyOptions, result *port.TenantRekey) error {
	if opts.Apply {
		retired, err := r.storage.RetireDemotedSigningKeys(ctx, tenantID)
		result.KeysRetired = retired
		return err
	}
	verifying, err := r.storage.GetActiveVerificationKeys(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, k := range verifying {
		if !k.IsActiveSigning && !k.DemotedAt.IsZero() {
			result.KeysRetired++
		}
	}
	return nil
}
