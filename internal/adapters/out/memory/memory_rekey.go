package memory

import (
	"bytes"
	"context"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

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
