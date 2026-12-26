package http

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Client authentication: the answer does not tell which clients exist
// =============================================================================

const knownClientHash = "$argon2id$stored"

// clientAuthFixture is the client authentication middleware over strict mocks, with a confidential client "known"
// (secret in the form), "basic" (secret in the header), "nosecret" (confidential, no secret stored) and "public".
type clientAuthFixture struct {
	t       *testing.T
	crypto  *portmock.CryptoMock
	handler http.Handler
	mw      *MiddlewareProvider
	tenant  uuid.UUID
	reached bool
}

func clientAuthApplication(clientID string, hash *string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
	methods := map[string]model.TokenEndpointAuthMethod{
		"known":    model.AuthMethodClientSecretPost,
		"basic":    model.AuthMethodClientSecretBasic,
		"nosecret": model.AuthMethodClientSecretPost,
		"public":   model.AuthMethodNone,
	}
	method, ok := methods[clientID]
	if !ok {
		return nil, nil, nil, port.ErrApplicationNotFound
	}
	app := &model.Application{ClientID: clientID}
	if clientID != "nosecret" && clientID != "public" {
		app.ClientSecretHash = hash
	}
	return app, &model.ApplicationProfile{TokenEndpointAuthMethod: method}, &model.ApplicationGroup{}, nil
}

func newClientAuthFixture(t *testing.T) *clientAuthFixture {
	t.Helper()
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	f := &clientAuthFixture{t: t, crypto: portmock.NewCryptoMock(ctrl), tenant: uuid.New()}

	hash := knownClientHash
	storage.GetApplicationByClientIDMock.Optional().Set(func(_ context.Context, _ uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error) {
		return clientAuthApplication(clientID, &hash)
	})

	f.mw = NewMiddlewareProvider(storage, f.crypto)
	f.handler = f.mw.ClientAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.reached = true
		w.WriteHeader(http.StatusOK)
	}))
	return f
}

func (f *clientAuthFixture) postForm(clientID, secret string) *httptest.ResponseRecorder {
	form := url.Values{}
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	if secret != "" {
		form.Set("client_secret", secret)
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return f.serve(req)
}

func (f *clientAuthFixture) postBasic(clientID, secret string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(""))
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret)))
	return f.serve(req)
}

func (f *clientAuthFixture) serve(req *http.Request) *httptest.ResponseRecorder {
	req = req.WithContext(context.WithValue(req.Context(), TenantIDContextKey, f.tenant))
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func assertAllEqual(t *testing.T, values []string, what string) {
	t.Helper()
	require.NotEmpty(t, values)
	for _, v := range values[1:] {
		assert.Equal(t, values[0], v, what+" is the same for every refusal")
	}
}

// Every way of being refused before a stored secret is compared gets the same status, the same body and the same
// challenge, and costs the time of one comparison.
func TestClientAuth_EveryRefusalLooksTheSameAndSpendsTheTimeOfAComparison(t *testing.T) {
	refusals := map[string]func(f *clientAuthFixture) *httptest.ResponseRecorder{
		"unknown client":          func(f *clientAuthFixture) *httptest.ResponseRecorder { return f.postForm("nobody", "s3cret") },
		"unknown client by basic": func(f *clientAuthFixture) *httptest.ResponseRecorder { return f.postBasic("nobody", "s3cret") },
		// registered for client_secret_post, presented by basic
		"known client, wrong method": func(f *clientAuthFixture) *httptest.ResponseRecorder { return f.postBasic("known", "s3cret") },
		// registered for client_secret_basic, presented in the form
		"known client, other method":     func(f *clientAuthFixture) *httptest.ResponseRecorder { return f.postForm("basic", "s3cret") },
		"client without a stored secret": func(f *clientAuthFixture) *httptest.ResponseRecorder { return f.postForm("nosecret", "s3cret") },
	}

	var statuses, bodies, challenges []string
	for name, refuse := range refusals {
		t.Run(name, func(t *testing.T) {
			f := newClientAuthFixture(t)
			f.crypto.CompareAgainstDummyMock.Expect("s3cret").Return()

			rec := refuse(f)

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.False(t, f.reached, "a refused client never reaches the handler")
			statuses = append(statuses, http.StatusText(rec.Code))
			bodies = append(bodies, rec.Body.String())
			challenges = append(challenges, rec.Header().Get("WWW-Authenticate"))
		})
	}
	assertAllEqual(t, bodies, "the body")
	assertAllEqual(t, challenges, "the challenge")
	assertAllEqual(t, statuses, "the status")
	assert.Contains(t, bodies[0], `"error":"invalid_client"`)
}

// A known client with the wrong secret is the one refusal that compares a stored hash, and it is answered exactly as an
// unknown client is.
func TestClientAuth_AWrongSecretIsAnsweredLikeAnUnknownClient(t *testing.T) {
	f := newClientAuthFixture(t)
	f.crypto.CompareCredentialMock.Expect(knownClientHash, "wrong").Return(false, nil)
	wrong := f.postForm("known", "wrong")

	g := newClientAuthFixture(t)
	g.crypto.CompareAgainstDummyMock.Expect("wrong").Return()
	unknown := g.postForm("nobody", "wrong")

	assert.Equal(t, unknown.Code, wrong.Code)
	assert.Equal(t, unknown.Body.String(), wrong.Body.String())
	assert.Equal(t, unknown.Header().Get("WWW-Authenticate"), wrong.Header().Get("WWW-Authenticate"))
}

// With no secret there is nothing to compare, for a known client and an unknown one alike, so neither is slowed down.
func TestClientAuth_ARequestWithoutASecretDoesNoComparison(t *testing.T) {
	for _, clientID := range []string{"known", "nobody"} {
		t.Run(clientID, func(t *testing.T) {
			f := newClientAuthFixture(t) // strict mocks: any crypto call fails the test

			rec := f.postForm(clientID, "")

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Contains(t, rec.Body.String(), `"error":"invalid_client"`)
		})
	}
}

func TestClientAuth_TheRightSecretAndAPublicClientPass(t *testing.T) {
	f := newClientAuthFixture(t)
	f.crypto.CompareCredentialMock.Expect(knownClientHash, "right").Return(true, nil)

	assert.Equal(t, http.StatusOK, f.postForm("known", "right").Code)
	assert.True(t, f.reached)

	p := newClientAuthFixture(t) // a public client is not compared
	assert.Equal(t, http.StatusOK, p.postForm("public", "").Code)
	assert.True(t, p.reached)
}

func TestClientAuth_AMissingClientIDIsABadRequestNotAnAuthenticationFailure(t *testing.T) {
	f := newClientAuthFixture(t)

	rec := f.postForm("", "")

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_request")
}

// =============================================================================
// Client authentication: failures are limited, successes never are
// =============================================================================

// limitClientFailures switches limiting on with room for two failures per address and client.
func (f *clientAuthFixture) limitClientFailures(proxies ...string) {
	f.mw.WithRateGate(gateFor(tight(proxies...)))
}

func gateFor(p port.RateLimitPolicy) *rateGate {
	g, _ := gateWith(p)
	return g
}

func (f *clientAuthFixture) postFormFrom(remote, clientID, secret string) *httptest.ResponseRecorder {
	form := url.Values{"client_id": {clientID}, "client_secret": {secret}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remote
	return f.serve(req)
}

// After two failures the third request is refused with a 429 before the secret is compared, so guessing costs the
// attacker the rate and costs us no hashing.
func TestClientAuth_FailuresAreLimitedPerAddressAndClient(t *testing.T) {
	f := newClientAuthFixture(t)
	f.limitClientFailures()
	f.crypto.CompareCredentialMock.Return(false, nil) // two wrong guesses reach the comparison, the third does not

	f.postFormFrom("203.0.113.7:1", "known", "g1")
	f.postFormFrom("203.0.113.7:2", "known", "g2")
	limited := f.postFormFrom("203.0.113.7:3", "known", "g3")

	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.NotEmpty(t, limited.Header().Get("Retry-After"))
	assert.Contains(t, limited.Body.String(), "too_many_requests")
	assert.Equal(t, uint64(2), f.crypto.CompareCredentialAfterCounter(), "no hash was computed for the refused request")
}

// Unknown clients are counted too, or probing client IDs would be free.
func TestClientAuth_FailuresOfUnknownClientsAreCountedToo(t *testing.T) {
	f := newClientAuthFixture(t)
	f.limitClientFailures()
	f.crypto.CompareAgainstDummyMock.Return()

	f.postFormFrom("203.0.113.7:1", "nobody", "g")
	f.postFormFrom("203.0.113.7:2", "nobody", "g")

	assert.Equal(t, http.StatusTooManyRequests, f.postFormFrom("203.0.113.7:3", "nobody", "g").Code)
}

// The point of counting failures only: a client that authenticates correctly can do so as often as it likes.
func TestClientAuth_SuccessesAreNeverCounted(t *testing.T) {
	f := newClientAuthFixture(t)
	f.limitClientFailures()
	f.crypto.CompareCredentialMock.Return(true, nil)

	for range 50 {
		require.Equal(t, http.StatusOK, f.postFormFrom("203.0.113.7:1", "known", "right").Code)
	}
}

func TestClientAuth_AnAttackerDoesNotUseUpTheBudgetOfARealClient(t *testing.T) {
	f := newClientAuthFixture(t)
	f.limitClientFailures()
	f.crypto.CompareCredentialMock.Set(func(_, secret string) (bool, error) { return secret == "right", nil })
	f.postFormFrom("203.0.113.7:1", "known", "g1")
	f.postFormFrom("203.0.113.7:2", "known", "g2")

	assert.Equal(t, http.StatusTooManyRequests, f.postFormFrom("203.0.113.7:3", "known", "g3").Code, "the attacker is held")
	assert.Equal(t, http.StatusOK, f.postFormFrom("198.51.100.9:1", "known", "right").Code, "the real client, elsewhere, is not")
}

// =============================================================================
// Client authentication: a busy server answers 503, which is not a failure to count
// =============================================================================

func TestClientAuth_ABusyServerAnswers503AndCountsNoFailure(t *testing.T) {
	f := newClientAuthFixture(t)
	f.limitClientFailures()
	f.crypto.CompareCredentialMock.Return(false, port.ErrBusy)

	for range 10 { // far past the limit of two failures
		rec := f.postFormFrom("203.0.113.7:1", "known", "right-secret")

		require.Equal(t, http.StatusServiceUnavailable, rec.Code, "never 429: busy is not a failure")
		assert.NotEmpty(t, rec.Header().Get("Retry-After"))
		assert.Contains(t, rec.Body.String(), "temporarily_unavailable")
		assert.NotContains(t, rec.Body.String(), "invalid_client", "the client is not told its secret was wrong")
	}
}
