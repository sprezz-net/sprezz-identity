package http

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// limited turns the limits of the three endpoints on, with room for two calls, in the world that has the real router.
func (w *userinfoWorld) limited() *sinkOfEvents {
	w.adapter.WithRateLimiter(memory.NewRateLimiter(portmock.NewMockClock(time.Now()), 0), endpointPolicy())
	sink := &sinkOfEvents{}
	w.adapter.rates.audit = sink
	return sink
}

func (w *userinfoWorld) revokeAs(clientID, secret, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, port.RouteRevoke, strings.NewReader("token="+token))
	req.Host = userinfoHost
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	req.SetBasicAuth(clientID, secret)
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return rec
}

// Through the real router: a resource server that authenticated is answered up to its rule, and then it gets a 429 that is no answer
// about the token, with the challenge of a retry and not the body of an introspection.
func TestRateEndpoints_AResourceServerIsAnsweredUpToItsRuleAndThenToldToWait(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()
	w.audience = []any{"c1", introspectorClient}
	sink := w.limited()

	for range 2 {
		require.Equal(t, http.StatusOK, w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant").Code)
	}
	refused := w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant")

	assert.Equal(t, http.StatusTooManyRequests, refused.Code)
	assert.NotEmpty(t, refused.Header().Get("Retry-After"))
	assert.NotContains(t, refused.Body.String(), "active", "it is no answer about the token, neither active nor inactive")
	events := sink.ofType(model.RateLimitExceededEvent)
	require.Len(t, events, 1)
	assert.Equal(t, "introspect", events[0].Details["limit"])
	assert.Equal(t, introspectorClient, events[0].ClientID)
	assert.Equal(t, w.tenant.ID, events[0].TenantID)
}

// Introspection and revocation do not share a counter.
func TestRateEndpoints_RevocationHasItsOwnCounter(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()
	w.limited()
	for range 3 {
		w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant")
	}
	require.Equal(t, http.StatusTooManyRequests, w.introspectAs(introspectorClient, introspectorSecret, "t").Code)

	assert.NotEqual(t, http.StatusTooManyRequests, w.revokeAs(introspectorClient, introspectorSecret, "token-of-this-tenant").Code)
}

// Revocation is limited too, through the real router: past its rule the client is told to wait, and the token it asked about is not
// touched, because the limit stands before the handler.
func TestRateEndpoints_RevocationIsLimitedPerClient(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()
	sink := w.limited()

	for range 2 {
		require.NotEqual(t, http.StatusTooManyRequests, w.revokeAs(introspectorClient, introspectorSecret, "token-of-this-tenant").Code)
	}
	refused := w.revokeAs(introspectorClient, introspectorSecret, "token-of-this-tenant")

	assert.Equal(t, http.StatusTooManyRequests, refused.Code)
	assert.NotEmpty(t, refused.Header().Get("Retry-After"))
	events := sink.ofType(model.RateLimitExceededEvent)
	require.Len(t, events, 1)
	assert.Equal(t, "revoke", events[0].Details["limit"])
	assert.Equal(t, introspectorClient, events[0].ClientID)
}

// The limit counts a client that proved who it is. A caller that the perimeter refuses is answered by the perimeter, and is not counted
// as that client: somebody who guesses a client ID cannot use up its budget.
func TestRateEndpoints_AFailedAuthenticationDoesNotSpendTheBudgetOfTheClient(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()
	w.limited()

	for range 5 {
		assert.Equal(t, http.StatusUnauthorized, w.introspectAs(introspectorClient, "not-the-secret", "token-of-this-tenant").Code)
	}

	assert.Equal(t, http.StatusOK, w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant").Code)
}

// Userinfo is counted per address, before the token is looked at, and is refused with the same 429.
func TestRateEndpoints_UserinfoIsLimitedPerAddressBeforeTheTokenIsRead(t *testing.T) {
	w := newUserinfoWorld(t)
	sink := w.limited()

	for range 2 {
		require.Equal(t, http.StatusOK, w.userinfo(userinfoHost, "token-of-this-tenant").Code)
	}
	refused := w.userinfo(userinfoHost, "token-of-this-tenant")

	assert.Equal(t, http.StatusTooManyRequests, refused.Code)
	assert.Empty(t, refused.Header().Get("WWW-Authenticate"), "it is no refusal of the token")
	assert.Equal(t, "userinfo", sink.ofType(model.RateLimitExceededEvent)[0].Details["limit"])
}

// A refused call reads nothing: the limit stands before the storage is asked for the token, the tenant or the user.
func TestRateEndpoints_ARefusedCallCostsNoReadOfTheUser(t *testing.T) {
	w := newUserinfoWorld(t)
	w.limited()
	for range 2 {
		require.Equal(t, http.StatusOK, w.userinfo(userinfoHost, "token-of-this-tenant").Code)
	}
	verifyCalls := w.crypto.VerifyTokenAfterCounter()

	for range 5 {
		assert.Equal(t, http.StatusTooManyRequests, w.userinfo(userinfoHost, "token-of-this-tenant").Code)
	}

	assert.Equal(t, verifyCalls, w.crypto.VerifyTokenAfterCounter(), "the token was not even verified for a refused call")
}
