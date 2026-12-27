package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	currentMasterKey  = "hex:9d88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad"
	previousMasterKey = "hex:6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386"
)

func TestValidateMasterKeys_AKeyAlone(t *testing.T) {
	cfg := Config{MasterKey: currentMasterKey}

	assert.NoError(t, cfg.validateMasterKeys())
}

func TestValidateMasterKeys_ACurrentAndAPreviousKey(t *testing.T) {
	cfg := Config{MasterKey: currentMasterKey, MasterKeyPrevious: previousMasterKey}

	assert.NoError(t, cfg.validateMasterKeys())
}

func TestValidateMasterKeys_ARefusedCurrentKeyStopsTheServer(t *testing.T) {
	for name, key := range map[string]string{
		"missing":         "",
		"no prefix":       "9d88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad",
		"a passphrase":    "thisisa32byteplaintextsecretkey!",
		"not random":      "hex:" + strings.Repeat("ab", 32),
		"sixteen bytes":   "hex:9d88562a67da94a660f23940a788748e",
		"hex that is not": "hex:zz88562a67da94a660f23940a788748eb3d1c73ff837f630ef0d87c2b34884ad",
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Config{MasterKey: key}).validateMasterKeys()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid configuration")
			assert.Contains(t, err.Error(), "SPREZZ_MASTER_KEY")
		})
	}
}

func TestValidateMasterKeys_ARefusedPreviousKeyStopsTheServerAndIsNamed(t *testing.T) {
	for name, previous := range map[string]string{
		"no prefix":     "6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386",
		"sixteen bytes": "hex:6ab237246d32cd2ae694256a9ad4dda0",
		"a passphrase":  "thisisa32byteplaintextsecretkey!",
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Config{MasterKey: currentMasterKey, MasterKeyPrevious: previous}).validateMasterKeys()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "SPREZZ_MASTER_KEY_PREVIOUS")
		})
	}
}

func TestValidateMasterKeys_ThePreviousKeyCannotBeTheCurrentOne(t *testing.T) {
	err := (&Config{MasterKey: currentMasterKey, MasterKeyPrevious: currentMasterKey}).validateMasterKeys()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "must differ")
}

func TestValidateMasterKeys_NeverPutsAKeyInTheError(t *testing.T) {
	err := (&Config{MasterKey: currentMasterKey, MasterKeyPrevious: "hex:" + currentMasterKey[4:36]}).validateMasterKeys()

	require.Error(t, err)
	assert.NotContains(t, err.Error(), currentMasterKey[4:])
}
