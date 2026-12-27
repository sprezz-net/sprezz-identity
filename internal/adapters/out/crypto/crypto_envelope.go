package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/google/uuid"
)

func (s *JWTSigner) encrypt(plaintext, key []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create cipher block: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("initialize gcm: %w", err)
	}

	// Generate a high-entropy cryptographically secure random 12-byte nonce
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate random nonce: %w", err)
	}

	// Seal appends the ciphertext directly to the nonce slice space
	return aesgcm.Seal(nil, nonce, plaintext, nil), nonce, nil
}

func (s *JWTSigner) decrypt(ciphertext, key, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher block: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize gcm: %w", err)
	}

	return aesgcm.Open(nil, nonce, ciphertext, nil)
}

func (s *JWTSigner) encryptDEK(plainDEK []byte) ([]byte, []byte, error) {
	// Reuses the optimized raw byte encryption utility using your configured masterKey string bytes
	return s.encrypt(plainDEK, s.masterKey)
}

// unwrapDEK opens a wrapped data encryption key with the master key and, when that fails and there is a previous key,
// with the previous one. AES-GCM authenticates, so a wrong key is always refused and never gives a wrong answer. It says
// whether the previous key was the one that opened it, which is what a key still to be wrapped again looks like.
func (s *JWTSigner) unwrapDEK(encDEK, nonce []byte) (key []byte, wrappedWithPrevious bool, err error) {
	key, err = s.decrypt(encDEK, s.masterKey, nonce)
	if err == nil {
		return key, false, nil
	}
	if s.previousMasterKey == nil {
		return nil, false, err
	}
	if key, prevErr := s.decrypt(encDEK, s.previousMasterKey, nonce); prevErr == nil {
		return key, true, nil
	}
	return nil, false, err
}

// decryptDEK is unwrapDEK for the signer's own use. It says once, per process, that a key was opened with the previous
// master key: the rekey command has to run, and then SPREZZ_MASTER_KEY_PREVIOUS has to go.
func (s *JWTSigner) decryptDEK(encDEK, nonce []byte) ([]byte, error) {
	key, previous, err := s.unwrapDEK(encDEK, nonce)
	if previous {
		s.previousWarned.Do(func() {
			slog.Warn("a data encryption key was opened with SPREZZ_MASTER_KEY_PREVIOUS: run the rekey command to wrap every key with SPREZZ_MASTER_KEY, then remove SPREZZ_MASTER_KEY_PREVIOUS")
		})
	}
	return key, err
}

// tenantKey is the unwrapped data encryption key (DEK) of a tenant with the nonce of the wrapped key it came from. The
// nonce names that wrapped key: it is new every time the key is wrapped, and the keys sealed with the DEK carry it
// (model.SigningKey.SealedUnder), so that storage refuses keys sealed with a DEK that was replaced in the meantime.
type tenantKey struct {
	key   []byte
	nonce []byte
}

// errDecryptKey is returned when the private key of a stored signing key cannot be opened with the DEK in hand. When the
// DEK was replaced between reading it and reading the keys, reading both again helps.
var errDecryptKey = errors.New("decrypt private key")

// tenantDEK returns the unwrapped data encryption key of a tenant, which must exist already.
func (s *JWTSigner) tenantDEK(ctx context.Context, tenantID uuid.UUID) (tenantKey, error) {
	encDEK, nonceDEK, err := s.storage.GetTenantDEK(ctx, tenantID)
	if err != nil {
		return tenantKey{}, fmt.Errorf("get tenant DEK: %w", err)
	}
	rawDEK, err := s.decryptDEK(encDEK, nonceDEK)
	if err != nil {
		return tenantKey{}, fmt.Errorf("decrypt tenant DEK: %w", err)
	}
	return tenantKey{key: rawDEK, nonce: nonceDEK}, nil
}
