package model

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What a token has to carry to be accepted, and what an ID token shows of a user the client did not ask for. The
// boundaries are the ones that matter: the second a token expires, the second it becomes valid.

var claimsNow = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

func validBase() BaseTokenClaims {
	return BaseTokenClaims{
		Issuer: "https://id.example.com", TenantID: uuid.New(),
		IssuedAt: claimsNow.Add(-time.Minute).Unix(), ExpiresAt: claimsNow.Add(time.Hour).Unix(),
	}
}

func TestBaseTokenClaims_ValidateRefusesWhatALifecycleCannotHave(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*BaseTokenClaims)
		message string
	}{
		{"no issuer", func(c *BaseTokenClaims) { c.Issuer = "" }, "issuer"},
		{"no tenant", func(c *BaseTokenClaims) { c.TenantID = uuid.Nil }, "tenant identity"},
		{"no issue time", func(c *BaseTokenClaims) { c.IssuedAt = 0 }, "iat"},
		{"expired", func(c *BaseTokenClaims) { c.ExpiresAt = claimsNow.Add(-time.Second).Unix() }, "expired"},
		{"not valid yet", func(c *BaseTokenClaims) { c.NotBefore = claimsNow.Add(time.Second).Unix() }, "not active yet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := validBase()
			tc.mutate(&claims)

			err := claims.Validate(claimsNow)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}

func TestBaseTokenClaims_ValidateAcceptsTheBoundariesOfTheLifecycle(t *testing.T) {
	t.Run("a token that expires this very second is still valid", func(t *testing.T) {
		claims := validBase()
		claims.ExpiresAt = claimsNow.Unix()
		assert.NoError(t, claims.Validate(claimsNow))
	})
	t.Run("a token that becomes valid this very second is valid", func(t *testing.T) {
		claims := validBase()
		claims.NotBefore = claimsNow.Unix()
		assert.NoError(t, claims.Validate(claimsNow))
	})
	t.Run("a token without an expiry or a start has no lifecycle to check", func(t *testing.T) {
		claims := validBase()
		claims.ExpiresAt, claims.NotBefore = 0, 0
		assert.NoError(t, claims.Validate(claimsNow))
	})
}

func TestTokenClaims_AUserTokenNamesItsPartitionAndAClientTokenDoesNot(t *testing.T) {
	user := TokenClaims{BaseTokenClaims: validBase()}
	user.Subject, user.ClientID = "user-1", "client-1"
	err := user.Validate(claimsNow)
	require.Error(t, err, "the subject is not the client: a person, whose partition has to be known")
	assert.Contains(t, err.Error(), "partition alias")

	user.PartitionAlias = "default"
	assert.NoError(t, user.Validate(claimsNow))

	machine := TokenClaims{BaseTokenClaims: validBase()}
	machine.Subject, machine.ClientID = "client-1", "client-1"
	assert.NoError(t, machine.Validate(claimsNow), "a machine token has no partition")
}

func TestTokenClaims_ValidateStartsFromTheBaseChecks(t *testing.T) {
	claims := TokenClaims{BaseTokenClaims: validBase(), PartitionAlias: "default"}
	claims.ExpiresAt = claimsNow.Add(-time.Hour).Unix()

	err := claims.Validate(claimsNow)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired", "an expired token is refused whatever else it carries")
}

func TestOIDCTokenClaims_ValidateNeedsAnAudience(t *testing.T) {
	claims := OIDCTokenClaims{BaseTokenClaims: validBase()}
	err := claims.Validate(claimsNow)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audience")

	claims.Audience = "client-1"
	assert.NoError(t, claims.Validate(claimsNow))

	claims.ExpiresAt = claimsNow.Add(-time.Second).Unix()
	err = claims.Validate(claimsNow)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired", "the base checks come first")
}

func TestOIDCTokenClaims_FilterByScopeShowsOnlyWhatTheScopesAllow(t *testing.T) {
	full := OIDCTokenClaims{
		Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace", PreferredUsername: "ada",
		Email: "ada@example.com", EmailVerified: true,
	}

	t.Run("openid alone shows no profile and no email", func(t *testing.T) {
		got := full.FilterByScope([]string{"openid"})
		assert.Empty(t, got.Name)
		assert.Empty(t, got.GivenName)
		assert.Empty(t, got.FamilyName)
		assert.Empty(t, got.PreferredUsername)
		assert.Empty(t, got.Email)
		assert.False(t, got.EmailVerified, "and not that it was verified")
	})
	t.Run("profile shows the name fields and not the email", func(t *testing.T) {
		got := full.FilterByScope([]string{"openid", "profile"})
		assert.Equal(t, "Ada Lovelace", got.Name)
		assert.Equal(t, "ada", got.PreferredUsername)
		assert.Empty(t, got.Email)
		assert.False(t, got.EmailVerified)
	})
	t.Run("email shows the address and whether it was verified, and not the name", func(t *testing.T) {
		got := full.FilterByScope([]string{"openid", "email"})
		assert.Equal(t, "ada@example.com", got.Email)
		assert.True(t, got.EmailVerified)
		assert.Empty(t, got.Name)
	})
	t.Run("both show everything", func(t *testing.T) {
		assert.Equal(t, full, full.FilterByScope([]string{"openid", "profile", "email"}))
	})
	t.Run("the claims it was called on are not changed", func(t *testing.T) {
		_ = full.FilterByScope(nil)
		assert.Equal(t, "Ada Lovelace", full.Name)
		assert.Equal(t, "ada@example.com", full.Email)
	})
}

func TestRefreshToken_CompleteNeedsTheAudiencesAnAccessTokenIsBuiltFrom(t *testing.T) {
	assert.False(t, RefreshToken{}.Complete(), "a token stored before the audiences were kept is refused: the user signs in again")
	assert.False(t, RefreshToken{Audiences: []string{}}.Complete())
	assert.True(t, RefreshToken{Audiences: []string{"api"}}.Complete())
}

func TestSoftwareStatementClaims_ValidateRefusesAStatementThatCannotBeTrusted(t *testing.T) {
	valid := func() *SoftwareStatementClaims {
		c := &SoftwareStatementClaims{SoftwareID: "software-1"}
		c.Issuer, c.IssuedAt, c.ExpiresAt = "https://id.example.com", claimsNow.Add(-time.Minute).Unix(), claimsNow.Add(time.Hour).Unix()
		return c
	}
	require.NoError(t, valid().Validate(claimsNow))

	cases := map[string]func(*SoftwareStatementClaims){
		"no issuer":      func(c *SoftwareStatementClaims) { c.Issuer = "" },
		"no issue time":  func(c *SoftwareStatementClaims) { c.IssuedAt = 0 },
		"expired":        func(c *SoftwareStatementClaims) { c.ExpiresAt = claimsNow.Add(-time.Second).Unix() },
		"not valid yet":  func(c *SoftwareStatementClaims) { c.NotBefore = claimsNow.Add(time.Second).Unix() },
		"no software id": func(c *SoftwareStatementClaims) { c.SoftwareID = "" },
		"a blank id":     func(c *SoftwareStatementClaims) { c.SoftwareID = "  \t" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			claims := valid()
			mutate(claims)
			assert.Error(t, claims.Validate(claimsNow))
		})
	}
	t.Run("a statement that expires this very second is still valid", func(t *testing.T) {
		claims := valid()
		claims.ExpiresAt = claimsNow.Unix()
		assert.NoError(t, claims.Validate(claimsNow))
	})
}
