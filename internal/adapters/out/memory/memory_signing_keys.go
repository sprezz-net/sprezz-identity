package memory

import (
	"bytes"
	"context"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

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
