package crypto

import (
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The wrappers give the JWT library the registered claims of the domain types, and what they say decides whether the
// library accepts a token: an expiry of zero must mean "none", not "expired in 1970", and a missing audience must come
// out as no audience, not as an audience of the empty string.
func TestClaimsWrappers_SayWhatTheDomainClaimsSay(t *testing.T) {
	const exp, iat, nbf = int64(2_000_000_000), int64(1_900_000_000), int64(1_950_000_000)
	base := model.BaseTokenClaims{Issuer: "https://issuer.example.com", Subject: "user-1", ExpiresAt: exp, IssuedAt: iat, NotBefore: nbf}

	tests := []struct {
		name     string
		claims   jwt.Claims
		audience jwt.ClaimStrings
	}{
		{"an access token", accessTokenClaimsWrapper{model.TokenClaims{BaseTokenClaims: base, Audiences: []string{"api-1", "api-2"}}}, jwt.ClaimStrings{"api-1", "api-2"}},
		{"an ID token", oidcTokenClaimsWrapper{model.OIDCTokenClaims{BaseTokenClaims: base, Audience: "client-1"}}, jwt.ClaimStrings{"client-1"}},
		{"a software statement", softwareStatementClaimsWrapper{model.SoftwareStatementClaims{
			Issuer: base.Issuer, Subject: base.Subject, ExpiresAt: exp, IssuedAt: iat, NotBefore: nbf, Audience: []string{"https://tenant.example.com"},
		}}, jwt.ClaimStrings{"https://tenant.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotExp, err := tt.claims.GetExpirationTime()
			require.NoError(t, err)
			assert.Equal(t, time.Unix(exp, 0), gotExp.Time)
			gotIat, err := tt.claims.GetIssuedAt()
			require.NoError(t, err)
			assert.Equal(t, time.Unix(iat, 0), gotIat.Time)
			gotNbf, err := tt.claims.GetNotBefore()
			require.NoError(t, err)
			assert.Equal(t, time.Unix(nbf, 0), gotNbf.Time)

			issuer, err := tt.claims.GetIssuer()
			require.NoError(t, err)
			assert.Equal(t, "https://issuer.example.com", issuer)
			subject, err := tt.claims.GetSubject()
			require.NoError(t, err)
			assert.Equal(t, "user-1", subject)
			audience, err := tt.claims.GetAudience()
			require.NoError(t, err)
			assert.Equal(t, tt.audience, audience)
		})
	}
}

func TestClaimsWrappers_AClaimThatIsNotSetIsNotThere(t *testing.T) {
	tests := []struct {
		name   string
		claims jwt.Claims
	}{
		{"an access token", accessTokenClaimsWrapper{}},
		{"an ID token", oidcTokenClaimsWrapper{}},
		{"a software statement", softwareStatementClaimsWrapper{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp, err := tt.claims.GetExpirationTime()
			require.NoError(t, err)
			assert.Nil(t, exp, "no expiry is not an expiry in 1970")
			iat, err := tt.claims.GetIssuedAt()
			require.NoError(t, err)
			assert.Nil(t, iat)
			nbf, err := tt.claims.GetNotBefore()
			require.NoError(t, err)
			assert.Nil(t, nbf)

			audience, err := tt.claims.GetAudience()
			require.NoError(t, err)
			assert.Empty(t, audience, "no audience is none, not one that is empty")
		})
	}
}

// Through the library: a token without an expiry is not refused for being expired, and one with a past expiry is.
func TestClaimsWrappers_TheLibraryReadsThemAsTheyAre(t *testing.T) {
	validate := func(c jwt.Claims) error { return jwt.NewValidator().Validate(c) }

	assert.NoError(t, validate(accessTokenClaimsWrapper{}), "a token with no times at all has nothing to be late for")
	assert.NoError(t, validate(accessTokenClaimsWrapper{model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{ExpiresAt: time.Now().Add(time.Hour).Unix()}}}))
	assert.ErrorIs(t, validate(accessTokenClaimsWrapper{model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{ExpiresAt: time.Now().Add(-time.Hour).Unix()}}}), jwt.ErrTokenExpired)
	assert.ErrorIs(t, validate(oidcTokenClaimsWrapper{model.OIDCTokenClaims{BaseTokenClaims: model.BaseTokenClaims{NotBefore: time.Now().Add(time.Hour).Unix()}}}), jwt.ErrTokenNotValidYet)
}
