package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func serverConfig(retention time.Duration) IdentityServerConfig {
	return IdentityServerConfig{
		KeyRetention:                 retention,
		SessionAbsoluteLifetime:      24 * time.Hour,
		AdminSessionAbsoluteLifetime: 8 * time.Hour,
	}
}

// A retired key stops verifying, so the retention has to outlast everything it signed that can still be in use: a
// token lives up to a day, and the ID token of a browser session is a logout hint until the session ends.
func TestValidateKeyRetention(t *testing.T) {
	tests := map[string]struct {
		retention time.Duration
		ok        bool
	}{
		"the default of three days":                    {72 * time.Hour, true},
		"exactly the longest a token or session lives": {24 * time.Hour, true},
		"shorter than the longest token":               {12 * time.Hour, false},
		"nothing configured":                           {0, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := serverConfig(tc.retention).validateKeyRetention()

			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "key_retention")
		})
	}
}

func TestValidateKeyRetention_FollowsALongerSession(t *testing.T) {
	cfg := serverConfig(48 * time.Hour)
	cfg.SessionAbsoluteLifetime = 7 * 24 * time.Hour

	err := cfg.validateKeyRetention()

	require.Error(t, err, "a session of a week keeps its logout hint for a week")
	assert.Contains(t, err.Error(), "168h")
}
