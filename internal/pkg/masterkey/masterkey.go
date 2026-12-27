// Package masterkey parses and checks SPREZZ_MASTER_KEY, the key that wraps the data encryption key of every tenant, and
// SPREZZ_MASTER_KEY_PREVIOUS, the key it replaces while the data encryption keys are being wrapped again.
//
// The value names its own encoding with a prefix, so nothing is guessed from its length:
//
//	hex:<64 hex characters>        for example hex:$(openssl rand -hex 32)
//	base64:<base64 of 32 bytes>    for example base64:$(openssl rand -base64 32)
//
// The decoded key must be exactly 32 bytes (AES-256) and must look random. A bare passphrase is refused on purpose: a
// string typed by a person has far less entropy than the 256 bits its length suggests.
package masterkey

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// Name and PreviousName are the environment variables that hold a master key; errors name the one that was read.
	Name         = "SPREZZ_MASTER_KEY"
	PreviousName = "SPREZZ_MASTER_KEY_PREVIOUS"

	// Size is the length in bytes of a decoded master key: an AES-256 key.
	Size = 32

	// HexPrefix and Base64Prefix start the value and name its encoding.
	HexPrefix    = "hex:"
	Base64Prefix = "base64:"

	// minDistinctBytes is how many different byte values a key of Size bytes must hold. A random key of 32 bytes holds
	// about 30; falling under 16 has a chance far below one in a billion, while a repeated pattern or a short phrase
	// stretched to length falls under it.
	minDistinctBytes = 16
)

// Parse decodes the value of SPREZZ_MASTER_KEY and returns the key. The errors never contain the value.
func Parse(value string) ([]byte, error) {
	return ParseAs(Name, value)
}

// ParseAs decodes the value of the environment variable called name, which the errors mention.
func ParseAs(name, value string) ([]byte, error) {
	key, err := decode(name, value)
	if err != nil {
		return nil, err
	}
	if len(key) != Size {
		return nil, fmt.Errorf("%s must decode to exactly %d bytes, got %d", name, Size, len(key))
	}
	if err := checkEntropy(name, key); err != nil {
		return nil, err
	}
	return key, nil
}

// ParsePrevious decodes the value of SPREZZ_MASTER_KEY_PREVIOUS, the key that SPREZZ_MASTER_KEY replaces while the data
// encryption keys are wrapped again. An empty value means there is none, and returns nil. The previous key follows the
// same rules as the current one, and must differ from it: two equal keys would hide a mistake, not rotate anything.
func ParsePrevious(value string, current []byte) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	key, err := ParseAs(PreviousName, value)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(key, current) == 1 {
		return nil, fmt.Errorf("%s must differ from %s", PreviousName, Name)
	}
	return key, nil
}

// decode reads the prefix and decodes the rest of the value with the encoding it names.
func decode(name, value string) ([]byte, error) {
	switch {
	case value == "":
		return nil, fmt.Errorf("%s must not be empty", name)
	case strings.HasPrefix(value, HexPrefix):
		key, err := hex.DecodeString(strings.TrimPrefix(value, HexPrefix))
		if err != nil {
			return nil, fmt.Errorf("%s is not valid hex after the hex: prefix", name)
		}
		return key, nil
	case strings.HasPrefix(value, Base64Prefix):
		return decodeBase64(name, strings.TrimPrefix(value, Base64Prefix))
	default:
		return nil, fmt.Errorf("%s must start with hex: or base64:, for example hex:$(openssl rand -hex 32)", name)
	}
}

// decodeBase64 accepts the padded and the unpadded standard encoding.
func decodeBase64(name, encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64 after the base64: prefix", name)
	}
	return key, nil
}

// checkEntropy refuses a key that cannot have come from a random source: one with few different byte values.
func checkEntropy(name string, key []byte) error {
	var seen [256]bool
	distinct := 0
	for _, b := range key {
		if !seen[b] {
			seen[b] = true
			distinct++
		}
	}
	if distinct < minDistinctBytes {
		return fmt.Errorf("%s does not look random (%d different byte values, at least %d needed); generate it with openssl rand -hex 32", name, distinct, minDistinctBytes)
	}
	return nil
}
