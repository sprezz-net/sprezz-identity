package model

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The small rules of the domain model that other layers lean on: the defaults of a tenant, who may sign in, how a user
// is named, what state a key is in.

func TestTenantConfig_EveryAssuranceLevelDefaultsToOne(t *testing.T) {
	levels := map[string]func(TenantConfig) int{
		"default aal":  TenantConfig.GetDefaultAAL,
		"default ial":  TenantConfig.GetDefaultIAL,
		"profile aal":  TenantConfig.GetProfileAAL,
		"name aal":     TenantConfig.GetNameAAL,
		"email aal":    TenantConfig.GetEmailAAL,
		"password aal": TenantConfig.GetPasswordAAL,
	}
	for name, level := range levels {
		assert.Equal(t, 1, level(TenantConfig{}), "%s: an unset level is the lowest, never zero", name)
	}
}

func TestTenantConfig_ALevelThatIsSetIsKeptAndANegativeOneIsNotTrusted(t *testing.T) {
	set := TenantConfig{DefaultAAL: 2, DefaultIAL: 3, ProfileAAL: 2, NameAAL: 3, EmailAAL: 2, PasswordAAL: 3}
	assert.Equal(t, 2, set.GetDefaultAAL())
	assert.Equal(t, 3, set.GetDefaultIAL())
	assert.Equal(t, 2, set.GetProfileAAL())
	assert.Equal(t, 3, set.GetNameAAL())
	assert.Equal(t, 2, set.GetEmailAAL())
	assert.Equal(t, 3, set.GetPasswordAAL())

	negative := TenantConfig{DefaultAAL: -1, DefaultIAL: -1, ProfileAAL: -1, NameAAL: -1, EmailAAL: -1, PasswordAAL: -1}
	assert.Equal(t, 1, negative.GetDefaultAAL())
	assert.Equal(t, 1, negative.GetDefaultIAL())
	assert.Equal(t, 1, negative.GetProfileAAL())
	assert.Equal(t, 1, negative.GetNameAAL())
	assert.Equal(t, 1, negative.GetEmailAAL())
	assert.Equal(t, 1, negative.GetPasswordAAL())
}

func TestUserProfile_IsLoginAllowedSaysWhyNot(t *testing.T) {
	cases := []struct {
		name    string
		profile UserProfile
		allowed bool
		err     error
	}{
		{"an activated user", UserProfile{LifecycleState: LifecycleActivated}, true, nil},
		{"a blocked user, whatever the state", UserProfile{LifecycleState: LifecycleActivated, Blocked: true}, false, ErrAccountBlocked},
		{"a user who requested an account", UserProfile{LifecycleState: LifecycleRequested}, false, ErrAccountApprovalPending},
		{"an invited user", UserProfile{LifecycleState: LifecycleInvited}, false, ErrAccountNotActivated},
		{"a created user", UserProfile{LifecycleState: LifecycleCreated}, false, ErrAccountNotActivated},
		{"a deactivated user", UserProfile{LifecycleState: LifecycleDeactivated}, false, ErrAccountDeactivated},
		{"a state nobody knows", UserProfile{LifecycleState: "archived"}, false, ErrAccountNotActivated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allowed, err := tc.profile.IsLoginAllowed()

			assert.Equal(t, tc.allowed, allowed)
			assert.Equal(t, tc.err, err)
		})
	}
}

func TestUserProfile_DisplayNameTakesTheBestNameThereIs(t *testing.T) {
	cases := []struct {
		name    string
		profile UserProfile
		want    string
	}{
		{"both parts", UserProfile{FirstName: "Ada", LastName: "Lovelace", Name: "legacy", PreferredUsername: "ada"}, "Ada Lovelace"},
		{"a first name alone has no stray space", UserProfile{FirstName: "Ada"}, "Ada"},
		{"a last name alone has no stray space", UserProfile{LastName: "Lovelace"}, "Lovelace"},
		{"blank parts do not count", UserProfile{FirstName: "  ", LastName: "\t", Name: "Ada L.", PreferredUsername: "ada"}, "Ada L."},
		{"the old single field when there are no parts", UserProfile{Name: " Ada Lovelace ", PreferredUsername: "ada"}, "Ada Lovelace"},
		{"the username when there is no name", UserProfile{PreferredUsername: "ada", Email: "ada@example.com"}, "ada"},
		{"the address at last, so a token never has an empty name", UserProfile{Email: "ada@example.com"}, "ada@example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.profile.DisplayName())
		})
	}
}

func TestPasswordCredential_IsBlockedUntilTheMomentItEnds(t *testing.T) {
	until := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	credential := &PasswordCredential{BlockedUntil: &until}

	assert.True(t, credential.IsBlocked(until.Add(-time.Second)))
	assert.False(t, credential.IsBlocked(until), "the moment it ends it is not blocked")
	assert.False(t, credential.IsBlocked(until.Add(time.Second)))
	assert.False(t, (&PasswordCredential{}).IsBlocked(until), "never blocked")
}

func TestConsoleGroupName_IsKeyedByTheTenantAndNotItsDomain(t *testing.T) {
	id := uuid.New()

	assert.Equal(t, ConsoleGroupPrefix+id.String(), ConsoleGroupName(id))
	assert.NotEqual(t, ConsoleGroupName(id), ConsoleGroupName(uuid.New()))
}

func TestTenant_BaseURIIsTheSchemeAndTheDomain(t *testing.T) {
	assert.Equal(t, "https://id.example.com", Tenant{Scheme: "https", Domain: "id.example.com"}.GetBaseURI())
	assert.Equal(t, "http://localhost:8100", Tenant{Scheme: "http", Domain: "localhost:8100"}.GetBaseURI())
}

func TestIdentityProviderConfig_JSONRoundTripFillsTheSecurityDefaults(t *testing.T) {
	var fromEmpty IdentityProviderConfig
	require.NoError(t, json.Unmarshal([]byte(`{}`), &fromEmpty))
	assert.Equal(t, "preferredUsername", fromEmpty.UsernameField)
	assert.Equal(t, 5, fromEmpty.MaxFailedVerificationCount)
	assert.Positive(t, fromEmpty.PasswordBlockedTime, "a stored provider without a lock-out is not one that never locks")

	var kept IdentityProviderConfig
	require.NoError(t, json.Unmarshal([]byte(`{"username_field":"email","max_failed_verification_count":3,"password_blocked_time":60}`), &kept))
	assert.Equal(t, "email", kept.UsernameField)
	assert.Equal(t, 3, kept.MaxFailedVerificationCount)

	encoded, err := json.Marshal(kept)
	require.NoError(t, err)
	var again IdentityProviderConfig
	require.NoError(t, json.Unmarshal(encoded, &again))
	assert.Equal(t, kept, again, "what is written is what is read")

	assert.Error(t, json.Unmarshal([]byte(`{"aal":"high"}`), &fromEmpty), "a value of the wrong type is not swallowed")
}

func TestSigningKey_StateFollowsTheLifeOfAKey(t *testing.T) {
	now := time.Now()
	assert.Equal(t, KeyActive, SigningKey{IsActiveSigning: true}.State())
	assert.Equal(t, KeyActive, SigningKey{IsActiveSigning: true, DemotedAt: now}.State(), "signing wins")
	assert.Equal(t, KeyDemoted, SigningKey{DemotedAt: now}.State())
	assert.Equal(t, KeyStaged, SigningKey{ActivatesAt: now}.State())
	assert.Equal(t, KeyDemoted, SigningKey{ActivatesAt: now, DemotedAt: now}.State(), "a key that was staged and signed since")
	assert.Equal(t, KeyDemoted, SigningKey{}.State(), "a key that never signed and was never staged is a demoted one with no date")
}

func TestSignatureAlgorithm_OnlyTheOnesTheServerSignsWithAreOffered(t *testing.T) {
	supported := SupportedSignatureAlgorithms()
	require.Equal(t, []SignatureAlgorithm{AlgRS256, AlgES256, AlgEdDSA}, supported)
	for _, alg := range supported {
		assert.True(t, alg.IsSupported(), alg)
		assert.NotEqual(t, string(alg), alg.Label(), "a supported one has a label for people")
	}
	assert.False(t, SignatureAlgorithm("none").IsSupported(), "none is never supported")
	assert.False(t, SignatureAlgorithm("HS256").IsSupported())
	assert.Equal(t, "PS256", SignatureAlgorithm("PS256").Label(), "an unknown one is shown as it is")
	assert.Equal(t, []string{"RS256", "ES256", "EdDSA"}, SignatureAlgorithmNames(supported))
	assert.Empty(t, SignatureAlgorithmNames(nil))
}
