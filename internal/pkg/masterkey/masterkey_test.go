package masterkey

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sequentialKey is 32 different bytes: 00 01 02 ... 1f.
func sequentialKey() []byte {
	key := make([]byte, Size)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func TestParse_AcceptsHexAndBase64OfThirtyTwoBytes(t *testing.T) {
	key := sequentialKey()

	tests := map[string]string{
		"hex":                    HexPrefix + hex.EncodeToString(key),
		"hex in upper case":      HexPrefix + strings.ToUpper(hex.EncodeToString(key)),
		"base64 with padding":    Base64Prefix + base64.StdEncoding.EncodeToString(key),
		"base64 without padding": Base64Prefix + base64.RawStdEncoding.EncodeToString(key),
	}
	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(value)
			require.NoError(t, err)
			assert.Equal(t, key, got)
		})
	}
}

func TestParse_RefusesAValueWithoutAPrefix(t *testing.T) {
	key := sequentialKey()

	tests := map[string]string{
		"raw 32 characters":          "thisisa32byteplaintextsecretkey!",
		"bare hex":                   hex.EncodeToString(key),
		"bare base64":                base64.StdEncoding.EncodeToString(key),
		"prefix in the wrong case":   "HEX:" + hex.EncodeToString(key),
		"a prefix that is not known": "raw:thisisa32byteplaintextsecretkey!",
	}
	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(value)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "must start with hex: or base64:")
		})
	}
}

func TestParse_RefusesEmpty(t *testing.T) {
	_, err := Parse("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not be empty")
}

func TestParse_RefusesAnythingButThirtyTwoBytes(t *testing.T) {
	for _, size := range []int{0, 1, 16, 24, 31, 33, 48, 64} {
		key := sequentialKey()
		for len(key) < size {
			key = append(key, byte(len(key)*7))
		}
		key = key[:min(size, len(key))]

		t.Run(fmt.Sprintf("hex of %d bytes", size), func(t *testing.T) {
			_, err := Parse(HexPrefix + hex.EncodeToString(key))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "exactly 32 bytes")
		})
		t.Run(fmt.Sprintf("base64 of %d bytes", size), func(t *testing.T) {
			_, err := Parse(Base64Prefix + base64.StdEncoding.EncodeToString(key))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "exactly 32 bytes")
		})
	}
}

func TestParse_RefusesAnEncodingThatDoesNotDecode(t *testing.T) {
	_, err := Parse(HexPrefix + "zz" + strings.Repeat("a", 62))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not valid hex")

	_, err = Parse(Base64Prefix + "!!!not-base64!!!")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not valid base64")
}

func TestParse_RefusesAKeyThatDoesNotLookRandom(t *testing.T) {
	tests := map[string][]byte{
		"all zero":              make([]byte, Size),
		"one byte repeated":     []byte(strings.Repeat("a", Size)),
		"two bytes alternating": []byte(strings.Repeat("ab", Size/2)),
		"a phrase repeated":     []byte(strings.Repeat("password", Size/8)),
		"fifteen different":     []byte("abcdefghijklmnoabcdefghijklmnoab"),
	}
	for name, key := range tests {
		t.Run(name, func(t *testing.T) {
			require.Len(t, key, Size)
			_, err := Parse(HexPrefix + hex.EncodeToString(key))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "does not look random")
		})
	}
}

func TestParse_AcceptsTheLeastDistinctBytesAllowed(t *testing.T) {
	key := []byte("abcdefghijklmnopabcdefghijklmnop") // 16 different values
	require.Len(t, key, Size)

	_, err := Parse(HexPrefix + hex.EncodeToString(key))
	require.NoError(t, err)
}

func TestParse_NeverPutsTheValueInAnError(t *testing.T) {
	secret := "thisisa32byteplaintextsecretkey!"
	for _, value := range []string{secret, HexPrefix + secret, Base64Prefix + secret, HexPrefix + hex.EncodeToString([]byte(secret))[:20]} {
		_, err := Parse(value)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secret)
	}
}
