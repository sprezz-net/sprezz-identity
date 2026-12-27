package crypto

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// getOrCreateKeyring returns the keyring of a tenant, from memory or from storage, and creates the keys of a tenant
// that has none. When the data encryption key is replaced while it runs, by the rekey command, it reads the key again
// and starts over, once.
func (s *JWTSigner) getOrCreateKeyring(ctx context.Context, tenant string, issuer string) (*tenantKeyring, error) {
	keyring, err := s.loadOrCreateKeyring(ctx, tenant, issuer)
	if errors.Is(err, port.ErrDEKChanged) || errors.Is(err, errDecryptKey) {
		return s.loadOrCreateKeyring(ctx, tenant, issuer)
	}
	return keyring, err
}

func (s *JWTSigner) loadOrCreateKeyring(ctx context.Context, tenant string, issuer string) (*tenantKeyring, error) {
	// 1. Read Lock: Fast check if this node already has the keys warm in memory
	s.mu.RLock()
	keyring, ok := s.keyrings[tenant]
	s.mu.RUnlock()
	if ok {
		return keyring, nil
	}

	// 2. Unlocked I/O: Resolve tenant details from the shared relational cluster store
	tenantModel, err := s.storage.ResolveTenantByDomain(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("crypto: resolve tenant domain failed: %w", err)
	}

	// Resolve or seed the shared data encryption key (DEK) inside the DB cluster
	dek, err := s.resolveOrCreateDEK(ctx, tenantModel)
	if err != nil {
		return nil, err
	}

	// 3. Cluster Sync Check: Query the shared DB to see if another cluster node already made keys
	activeKeys, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return nil, fmt.Errorf("crypto: active signing keys fetch failed: %w", err)
	}

	// CLUSTER GUARD: If keys exist in DB, load them natively instead of generating new ones on the fly!
	if len(activeKeys) > 0 {
		activeKeys, err = s.completeKeys(ctx, issuer, tenantModel, dek, activeKeys)
		if err != nil {
			return nil, err
		}
		return s.loadKeyringFromDB(ctx, tenant, tenantModel, dek.key, activeKeys)
	}

	// 4. Fallback Bootstrap: Only execute generation if the DB cluster is completely fresh (Zero keys exist)
	keyring, err = s.bootstrapKeyring(ctx, tenant, issuer, tenantModel, dek)
	if errors.Is(err, port.ErrSigningKeyConflict) {
		// Another node created the keys of this tenant between our check and our insert: its keys are the ones in storage
		// now, so use them and drop ours.
		return s.loadStoredKeyring(ctx, tenant, tenantModel, dek.key)
	}
	return keyring, err
}

// completeKeys gives a tenant the keys of the algorithms it lacks. A tenant created before an algorithm was supported
// has no key of it, and a profile that asks for it would fail at signing until the next rotation. The missing keys are
// created when the keyring loads, and stored all together or not at all. When another node stored a key of the
// algorithm first, storage refuses ours and the keys in storage are the ones to use.
func (s *JWTSigner) completeKeys(ctx context.Context, issuer string, tenantModel *model.Tenant, dek tenantKey, active []model.SigningKey) ([]model.SigningKey, error) {
	missing := missingAlgorithms(active)
	if len(missing) == 0 {
		return active, nil
	}
	fresh, err := s.generateKeysFor(issuer, missing, dek)
	if err != nil {
		return nil, fmt.Errorf("crypto: could not create the missing %v signing keys: %w", missing, err)
	}
	if err := s.storage.InsertSigningKeys(ctx, tenantModel.ID, fresh.records); err != nil && !errors.Is(err, port.ErrSigningKeyConflict) {
		return nil, fmt.Errorf("crypto: could not store the missing %v signing keys: %w", missing, err)
	}
	reloaded, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return nil, fmt.Errorf("crypto: active signing keys fetch failed: %w", err)
	}
	return reloaded, nil
}

// missingAlgorithms returns the supported algorithms that none of the active keys is a key of.
func missingAlgorithms(active []model.SigningKey) []model.SignatureAlgorithm {
	have := make(map[string]bool, len(active))
	for _, k := range active {
		have[k.Algorithm] = true
	}
	var missing []model.SignatureAlgorithm
	for _, alg := range model.SupportedSignatureAlgorithms() {
		if !have[string(alg)] {
			missing = append(missing, alg)
		}
	}
	return missing
}

// loadStoredKeyring builds the keyring of a tenant from the keys in storage.
func (s *JWTSigner) loadStoredKeyring(ctx context.Context, tenant string, tenantModel *model.Tenant, rawDEK []byte) (*tenantKeyring, error) {
	activeKeys, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return nil, fmt.Errorf("crypto: active signing keys fetch failed: %w", err)
	}
	if len(activeKeys) == 0 {
		return nil, errors.New("crypto: the keys of the tenant were created by another node but cannot be read")
	}
	return s.loadKeyringFromDB(ctx, tenant, tenantModel, rawDEK, activeKeys)
}

func (s *JWTSigner) resolveOrCreateDEK(ctx context.Context, tenantModel *model.Tenant) (tenantKey, error) {
	encDEK, nonceDEK, err := s.storage.GetTenantDEK(ctx, tenantModel.ID)
	if err == nil && len(encDEK) > 0 {
		rawDEK, err := s.decryptDEK(encDEK, nonceDEK)
		if err != nil {
			return tenantKey{}, err
		}
		return tenantKey{key: rawDEK, nonce: nonceDEK}, nil
	}

	rawDEK := make([]byte, 32)
	if _, err := rand.Read(rawDEK); err != nil {
		return tenantKey{}, fmt.Errorf("generate random DEK: %w", err)
	}
	encryptedDEK, nonce, err := s.encryptDEK(rawDEK)
	if err != nil {
		return tenantKey{}, fmt.Errorf("encrypt tenant DEK: %w", err)
	}
	if err := s.storage.InsertTenantDEK(ctx, tenantModel.ID, encryptedDEK, nonce); err != nil {
		if errors.Is(err, port.ErrTenantDEKExists) {
			// Another node stored a key first. The signing keys in storage are wrapped with that one, not ours.
			return s.tenantDEK(ctx, tenantModel.ID)
		}
		return tenantKey{}, fmt.Errorf("insert tenant DEK: %w", err)
	}
	return tenantKey{key: rawDEK, nonce: nonce}, nil
}

func (s *JWTSigner) bootstrapKeyring(ctx context.Context, tenant, issuer string, tenantModel *model.Tenant, dek tenantKey) (*tenantKeyring, error) {
	// 1. FAST MEMORY CHECK: Check if another thread already bootstrapped this tenant
	s.mu.RLock()
	existing, exists := s.keyrings[tenant]
	s.mu.RUnlock()
	if exists {
		return existing, nil
	}

	// 2. UNLOCKED CRYPTO OPERATIONS: Generate keys without blocking other application threads
	fresh, err := s.generateKeySet(issuer, dek)
	if err != nil {
		return nil, fmt.Errorf("generate tenant keys: %w", err)
	}
	// All of the keys or none. When another node stored the keys of this tenant first, storage refuses ours with
	// ErrSigningKeyConflict and the caller uses the stored ones.
	if err := s.storage.InsertSigningKeys(ctx, tenantModel.ID, fresh.records); err != nil {
		return nil, err
	}

	// 3. CHRONOLOGICAL LOCKING: Lock quickly at the end to save to cache map
	s.mu.Lock()
	defer s.mu.Unlock()
	// Double check memory safety after acquiring write lock
	if existing, exists := s.keyrings[tenant]; exists {
		return existing, nil
	}
	newKeyring := &tenantKeyring{
		ActiveKids: map[model.SignatureAlgorithm]string{},
		Keys:       map[string]any{},
		JWKS:       fresh.jwks(),
	}
	for _, k := range fresh.keys {
		newKeyring.ActiveKids[k.alg] = k.kid
		newKeyring.Keys[k.kid] = k.private
		s.flatPublicKeys[k.kid] = k.public
	}
	s.keyrings[tenant] = newKeyring
	return newKeyring, nil
}

func (s *JWTSigner) loadKeyringFromDB(ctx context.Context, tenant string, tenantModel *model.Tenant, rawDEK []byte, activeKeys []model.SigningKey) (*tenantKeyring, error) {
	verKeys, err := s.storage.GetActiveVerificationKeys(ctx, tenantModel.ID)
	if err != nil {
		verKeys = nil // the keys that sign are enough to serve; the older ones are added by the next refresh
	}
	newKeyring, publics, err := s.assembleKeyring(rawDEK, activeKeys, verKeys)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, exists := s.keyrings[tenant]; exists {
		return existing, nil
	}
	s.keyrings[tenant] = newKeyring
	for kid, public := range publics {
		s.flatPublicKeys[kid] = public
	}
	return newKeyring, nil
}

// assembleKeyring builds the contents of a tenant's keyring from what storage holds: the private keys of the keys that
// sign are unwrapped and parsed, and the published key set is every key that verifies, the staged ones included. It also
// returns the public key of every published key by its ID, for the verification cache.
func (s *JWTSigner) assembleKeyring(rawDEK []byte, active, verification []model.SigningKey) (*tenantKeyring, map[string]any, error) {
	keyring := &tenantKeyring{ActiveKids: map[model.SignatureAlgorithm]string{}, Keys: map[string]any{}}
	publics := map[string]any{}
	var jwks []map[string]any

	for i := range active {
		k := active[i]
		priv, err := s.unsealKey(k, rawDEK)
		if err != nil {
			return nil, nil, err
		}
		keyring.Keys[k.Kid] = priv
		keyring.ActiveKids[model.SignatureAlgorithm(k.Algorithm)] = k.Kid
		if pub := publicKeyOf(priv); pub != nil {
			publics[k.Kid] = pub
		}
		jwks = append(jwks, k.PublicJWK)
	}
	jwks = mergeVerificationKeys(jwks, verification)
	for i := range verification {
		vk := verification[i]
		if _, known := publics[vk.Kid]; known {
			continue
		}
		if pub, err := s.FindPublicKeyInJWKS(jwks, vk.Kid); err == nil {
			publics[vk.Kid] = pub
		}
	}
	keyring.JWKS = jwks
	return keyring, publics, nil
}

// unsealKey unwraps and parses the private key of a stored key.
func (s *JWTSigner) unsealKey(k model.SigningKey, rawDEK []byte) (any, error) {
	decrypted, err := s.decrypt(k.RawEncryptedPrivateKey, rawDEK, k.CryptoNonce)
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", errDecryptKey, k.Kid, err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(decrypted)
	if err != nil {
		return nil, fmt.Errorf("parse decrypted private key: %w", err)
	}
	return parsed, nil
}
