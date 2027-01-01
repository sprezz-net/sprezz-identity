package service

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Helpers: a client that is public or confidential, with PKCE required or not
// =============================================================================

const (
	pkceVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // RFC 7636 appendix B
	pkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// pkceProfile sets how the client of the world signs in and whether its profile requires PKCE. The profile is shared by
// pointer with the application the world resolves, so this changes what the service sees.
func (w *refreshWorld) pkceProfile(t *testing.T, public, requirePKCE bool) {
	t.Helper()
	w.profile.RequirePKCE = requirePKCE
	w.profile.TokenEndpointAuthMethod = model.AuthMethodClientSecretPost
	if public {
		w.profile.TokenEndpointAuthMethod = model.AuthMethodNone
	}
	require.NoError(t, w.storage.UpdateApplicationProfile(context.Background(), w.tenant.ID, *w.profile))
}

// authorize makes the authorization request of an already signed-in user, which is where a code is issued.
func (w *refreshWorld) authorize(challenge, method string) (*port.AuthorizeExecutionResult, error) {
	return w.svc.ProcessAuthorizeRequest(context.Background(), port.AuthorizeRequestCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RedirectURI: "https://app.example.com/cb",
		CodeChallenge: challenge, ChallengeMethod: method, State: "state-0123456789-abcdef", Scopes: []string{"openid"},
		ActiveSession: &model.SSOSession{ID: uuid.New(), TenantID: w.tenant.ID, PartitionID: w.partition.ID, State: model.SSOSessionActive, UserProfileID: w.userID},
	})
}

// issuedCode reads back the authorization code that the redirect URL of an authorization response carries.
func (w *refreshWorld) issuedCode(t *testing.T, redirect string) *model.AuthorizationCodeSession {
	t.Helper()
	u, err := url.Parse(redirect)
	require.NoError(t, err)
	code := u.Query().Get("code")
	require.NotEmpty(t, code, redirect)
	session, err := w.storage.GetAndConsumeAuthSession(context.Background(), w.tenant.ID, code)
	require.NoError(t, err)
	return session
}

// tradeCode stores the authorization code a sign-in leaves behind, bound to challenge (none when empty), and trades it
// with verifier.
func (w *refreshWorld) tradeCode(challenge, verifier string) (*model.TokenSetResponse, error) {
	w.ensureUser()
	code := uuid.NewString()
	require.NoError(w.t, w.storage.SaveAuthSession(context.Background(), model.AuthorizationCodeSession{
		Code: code, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: w.userID.String(),
		RedirectURI: "https://app.example.com/cb", Scopes: []string{"openid"}, ExpiresAt: w.clock.Now().Add(time.Minute), SessionID: uuid.NewString(),
		CodeChallenge: challenge, ChallengeMethod: model.CodeChallengeMethodS256,
	}))
	return w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: code, CodeVerifier: verifier,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})
}

// =============================================================================
// /authorize: a client that must use PKCE cannot go without
// =============================================================================

func TestPKCE_AuthorizeRefusesARequestWithoutAChallengeWhenTheProfileRequiresIt(t *testing.T) {
	for _, public := range []bool{true, false} {
		w := newRefreshWorld(t)
		w.pkceProfile(t, public, true)

		_, err := w.authorize("", "")

		require.ErrorIs(t, err, port.ErrInvalidRequest, "public=%v", public)
		assert.ErrorIs(t, err, port.ErrPKCEChallengeRequired)
		assert.Contains(t, err.Error(), "code_challenge", "the refusal names the parameter, as RFC 7636 asks")
	}
}

func TestPKCE_AuthorizeIssuesACodeBoundToTheChallenge(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, true, true)

	result, err := w.authorize(pkceChallenge, "S256")

	require.NoError(t, err)
	assert.Equal(t, port.ActionEmitAuthorizationCode, result.Action)
	stored := w.issuedCode(t, result.RedirectURL)
	assert.Equal(t, pkceChallenge, stored.CodeChallenge, "the code carries the challenge the token endpoint will check")
	assert.Equal(t, model.CodeChallengeMethodS256, stored.ChallengeMethod)
}

func TestPKCE_AuthorizeRefusesAMethodThatIsNotS256(t *testing.T) {
	for _, method := range []string{"plain", "S512", "s256", ""} {
		w := newRefreshWorld(t)
		w.pkceProfile(t, false, false) // even where PKCE is optional, a method it cannot honour is refused

		_, err := w.authorize(pkceChallenge, method)

		assert.ErrorIs(t, err, port.ErrInvalidRequest, "method %q", method)
		assert.ErrorIs(t, err, port.ErrPKCEMethodUnsupported, "method %q", method)
	}
}

func TestPKCE_AuthorizeRefusesAMalformedChallengeAndAMethodWithoutOne(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, false, false)

	_, short := w.authorize("abc", "S256")
	_, orphan := w.authorize("", "S256")

	assert.ErrorIs(t, short, port.ErrPKCEChallengeInvalid)
	assert.ErrorIs(t, orphan, port.ErrPKCEMethodWithout)
}

func TestPKCE_AuthorizeLetsAConfidentialClientWithoutTheSettingSkipIt(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, false, false)

	result, err := w.authorize("", "")

	require.NoError(t, err)
	assert.Equal(t, port.ActionEmitAuthorizationCode, result.Action)
}

// =============================================================================
// Token endpoint: the check that really protects a code
// =============================================================================

func TestPKCE_TheTokenEndpointRedeemsACodeWithTheRightVerifier(t *testing.T) {
	for _, public := range []bool{true, false} {
		w := newRefreshWorld(t)
		w.pkceProfile(t, public, true)

		tokens, err := w.tradeCode(pkceChallenge, pkceVerifier)

		require.NoError(t, err, "public=%v", public)
		assert.NotEmpty(t, tokens.AccessToken)
	}
}

// Whoever took the code from the redirect does not have the verifier, so a wrong or missing one is refused.
func TestPKCE_TheTokenEndpointRefusesAWrongMissingOrMalformedVerifier(t *testing.T) {
	tests := []struct {
		name     string
		verifier string
		want     error
	}{
		{"none", "", port.ErrPKCEVerifierMissing},
		{"a wrong one", "b" + pkceVerifier[1:], port.ErrPKCEVerifierMismatch},
		{"one that is too short", "short", port.ErrPKCEVerifierInvalid},
		{"one with a character outside the set", pkceVerifier[:42] + "+", port.ErrPKCEVerifierInvalid},
		{"the challenge sent as if it were the verifier", pkceChallenge, port.ErrPKCEVerifierMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRefreshWorld(t)
			w.pkceProfile(t, true, true)

			_, err := w.tradeCode(pkceChallenge, tc.verifier)

			require.ErrorIs(t, err, port.ErrInvalidGrant, "RFC 7636 section 4.6")
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

// A code that was issued without a challenge is refused for a client that has to use PKCE: it covers a code issued before
// the setting was switched on, and a code made by a path that skipped the check at /authorize.
func TestPKCE_ACodeWithoutAChallengeIsRefusedWhereThePKCEIsRequired(t *testing.T) {
	for _, public := range []bool{true, false} {
		w := newRefreshWorld(t)
		w.pkceProfile(t, public, true)

		_, err := w.tradeCode("", "")

		require.ErrorIs(t, err, port.ErrInvalidGrant, "public=%v", public)
		assert.Contains(t, err.Error(), "PKCE")
	}
}

func TestPKCE_ACodeWithoutAChallengeStillWorksWhereNoPKCEIsRequired(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, false, false)

	tokens, err := w.tradeCode("", "")

	require.NoError(t, err)
	assert.NotEmpty(t, tokens.AccessToken)
}

// A client that sent a challenge is held to it whether or not its profile requires PKCE: sending one is a promise.
func TestPKCE_AChallengeThatWasSentIsEnforcedEvenWhereNotRequired(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, false, false)

	_, err := w.tradeCode(pkceChallenge, "")

	assert.ErrorIs(t, err, port.ErrInvalidGrant)
}

// A refused verifier leaves no code to guess at again: the code is consumed before the check, as it always was.
func TestPKCE_ARefusedVerifierSpendsTheCode(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, true, true)
	w.ensureUser()
	code := uuid.NewString()
	require.NoError(t, w.storage.SaveAuthSession(context.Background(), model.AuthorizationCodeSession{
		Code: code, TenantID: w.tenant.ID, PartitionID: w.partition.ID, ClientID: refreshTestClient, Subject: w.userID.String(),
		RedirectURI: "https://app.example.com/cb", Scopes: []string{"openid"}, ExpiresAt: w.clock.Now().Add(time.Minute), SessionID: uuid.NewString(),
		CodeChallenge: pkceChallenge, ChallengeMethod: model.CodeChallengeMethodS256,
	}))
	trade := func(verifier string) error {
		_, err := w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
			TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: code, CodeVerifier: verifier,
			Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
		})
		return err
	}

	require.Error(t, trade("wrong"+pkceVerifier[5:]))

	assert.Error(t, trade(pkceVerifier), "a code is single use: guessing at the verifier does not give a second try")
}

// =============================================================================
// Pushed authorization requests: the same rule, before the request is stored
// =============================================================================

func (w *refreshWorld) push(challenge, method string) (*port.PushedAuthResponse, error) {
	return w.svc.ProcessPushedAuthorization(context.Background(), port.PushedAuthCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, IsClientAuthenticated: true, RedirectURI: "https://app.example.com/cb",
		CodeChallenge: challenge, ChallengeMethod: method, Scopes: []string{"openid"}, State: "state-0123456789-abcdef",
	})
}

func TestPKCE_APushedRequestFollowsTheSameRules(t *testing.T) {
	tests := []struct {
		name      string
		public    bool
		required  bool
		challenge string
		method    string
		want      error
	}{
		{"required and sent", true, true, pkceChallenge, "S256", nil},
		{"required and missing", true, true, "", "", port.ErrPKCEChallengeRequired},
		{"plain", false, false, pkceVerifier, "plain", port.ErrPKCEMethodUnsupported},
		{"no method (the handler no longer fills S256 in)", false, false, pkceChallenge, "", port.ErrPKCEMethodUnsupported},
		{"malformed challenge", false, false, "abc", "S256", port.ErrPKCEChallengeInvalid},
		{"optional and missing", false, false, "", "", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRefreshWorld(t)
			w.pkceProfile(t, tc.public, tc.required)

			_, err := w.push(tc.challenge, tc.method)

			if tc.want == nil {
				assert.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, port.ErrInvalidRequest)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

// The challenge a pushed request stored is the one the authorization request then binds its code to.
func TestPKCE_APushedChallengeIsCarriedToTheCode(t *testing.T) {
	w := newRefreshWorld(t)
	w.pkceProfile(t, true, true)
	pushed, err := w.push(pkceChallenge, "S256")
	require.NoError(t, err)

	result, err := w.svc.ProcessAuthorizeRequest(context.Background(), port.AuthorizeRequestCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, RequestURI: pushed.RequestURI,
		ActiveSession: &model.SSOSession{ID: uuid.New(), TenantID: w.tenant.ID, PartitionID: w.partition.ID, State: model.SSOSessionActive, UserProfileID: w.userID},
	})

	require.NoError(t, err)
	assert.Equal(t, pkceChallenge, w.issuedCode(t, result.RedirectURL).CodeChallenge)
}

// =============================================================================
// A public client that predates the rule keeps working, and the server says so
// =============================================================================

// captureLog routes slog to a buffer for the length of a test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

func TestPKCE_APublicClientThatPredatesTheRuleKeepsWorkingAndIsWarnedAbout(t *testing.T) {
	logs := captureLog(t)
	w := newRefreshWorld(t)
	w.pkceProfile(t, true, false) // public, registered before PKCE was required

	result, err := w.authorize("", "")

	require.NoError(t, err, "existing clients are left alone")
	assert.Equal(t, port.ActionEmitAuthorizationCode, result.Action)
	assert.Contains(t, logs.String(), "without PKCE")
	assert.Contains(t, logs.String(), refreshTestClient, "the log names the client, so an administrator knows which one")
	assert.Contains(t, logs.String(), "require_pkce")
}

func TestPKCE_NoWarningWhereThereIsNothingToWarnAbout(t *testing.T) {
	tests := []struct {
		name      string
		public    bool
		required  bool
		challenge string
	}{
		{"a public client that uses PKCE", true, true, pkceChallenge},
		{"a public client not required to, that uses it anyway", true, false, pkceChallenge},
		{"a confidential client without it", false, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			w := newRefreshWorld(t)
			w.pkceProfile(t, tc.public, tc.required)
			method := ""
			if tc.challenge != "" {
				method = "S256"
			}

			_, err := w.authorize(tc.challenge, method)

			require.NoError(t, err)
			assert.NotContains(t, logs.String(), "without PKCE")
		})
	}
}

func TestPKCE_ARefusedRequestIsNotLoggedAsAnUnprotectedClient(t *testing.T) {
	logs := captureLog(t)
	w := newRefreshWorld(t)
	w.pkceProfile(t, true, true)

	_, err := w.authorize("", "")

	require.Error(t, err)
	assert.NotContains(t, logs.String(), "without PKCE", "a client that is refused is not running without PKCE")
}
