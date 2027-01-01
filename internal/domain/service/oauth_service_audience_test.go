package service

import (
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenIsForClient_TheClientOfTheTokenOrAnyoneItNames(t *testing.T) {
	token := &model.IntrospectionResponse{ClientID: "app", Audience: []string{"app", "orders-api"}}
	cases := map[string]struct {
		token  *model.IntrospectionResponse
		caller string
		want   bool
	}{
		"the client of the token":  {token, "app", true},
		"a resource server named":  {token, "orders-api", true},
		"a client that is not":     {token, "billing-api", false},
		"nobody":                   {token, "", false},
		"client, audience absent":  {&model.IntrospectionResponse{ClientID: "m2m"}, "m2m", true},
		"not named, no audience":   {&model.IntrospectionResponse{ClientID: "m2m"}, "orders-api", false},
		"a prefix is not a name":   {token, "orders", false},
		"a token with no client":   {&model.IntrospectionResponse{Audience: []string{"orders-api"}}, "orders-api", true},
		"no client, not named":     {&model.IntrospectionResponse{}, "orders-api", false},
		"an empty name is nobody":  {&model.IntrospectionResponse{Audience: []string{""}}, "", false},
		"a case is a difference":   {token, "Orders-API", false},
		"whitespace is a distinct": {token, " orders-api", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, tokenIsForClient(tc.token, tc.caller))
		})
	}
}

// aud is a string or a list (RFC 7519 section 4.1.3), and arrives as whatever the decoder made of it. Anything else names nobody.
func TestAudienceOf_ReadsEveryFormOfTheClaim(t *testing.T) {
	cases := map[string]struct {
		claim any
		want  []string
	}{
		"a string":             {"orders-api", []string{"orders-api"}},
		"a list of strings":    {[]string{"a", "b"}, []string{"a", "b"}},
		"a decoded list":       {[]any{"a", "b"}, []string{"a", "b"}},
		"a list with a number": {[]any{"a", 7, "b"}, []string{"a", "b"}},
		"an empty string":      {"", nil},
		"an empty list":        {[]any{}, []string{}},
		"absent":               {nil, nil},
		"a number":             {42, nil},
		"an object":            {map[string]any{"a": "b"}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, audienceOf(tc.claim))
		})
	}
}

// What the token says of its audience reaches the answer, so the resource server can see who else the token is for.
func TestIntrospectAudience_TheAnswerHoldsTheAudienceAndTheClient(t *testing.T) {
	w, _, token := gatedWorld(t)

	got, err := w.introspectWithMethod(token, string(model.AuthMethodClientSecretBasic))

	require.NoError(t, err)
	assert.Equal(t, refreshTestClient, got.ClientID)
	assert.Contains(t, got.Audience, refreshTestClient)
}

// A client that the token does not name is told nothing of it: the answer is the one of an unknown token, it is published, and the
// server has read nothing for the user, because the question was settled before that.
func TestIntrospectAudience_AClientThatIsNotNamedIsRefusedBeforeAnythingIsRead(t *testing.T) {
	w, faulty, token := gatedWorld(t)
	faulty.userReads = 0
	faulty.userErr = errStorageDown
	sink := &recordingEvent{}
	w.svc.event = sink

	got, err := w.svc.ProcessTokenIntrospection(t.Context(), port.IntrospectTokenCommand{
		TenantID: w.tenant.ID, ClientID: "some-other-api", IsClientAuthenticated: true,
		ClientAuthMethod: string(model.AuthMethodClientSecretBasic), TargetTokenString: token,
	})

	require.NoError(t, err)
	assert.Equal(t, &model.IntrospectionResponse{Active: false}, got, "nothing of the token")
	assert.Zero(t, faulty.userReads)
	event := sink.only(t, model.IntrospectTokenFailedEvent)
	assert.Equal(t, string(causeNotForClient), event.Reason)
	assert.Equal(t, "some-other-api", event.ClientID)
	assert.Len(t, sink.ofTypeIn(model.IntrospectTokenCalledEvent), 1, "it is still counted as an answer, as an inactive one")
}

// A client that is named is answered, and the user is still looked at: the audience is one gate and the user is another.
func TestIntrospectAudience_ANamedClientStillMeetsTheGateOfTheUser(t *testing.T) {
	w, _, token := gatedWorld(t)
	w.setUser(func(u *model.UserProfile) { u.Blocked = true })

	got, err := w.introspectWithMethod(token, string(model.AuthMethodClientSecretBasic))

	require.NoError(t, err)
	assert.False(t, got.Active)
}

// The older entry point asks for a client too, and gives the same answer.
func TestIntrospectAudience_TheDirectEntryPointAsksForAClientToo(t *testing.T) {
	w, _, token := gatedWorld(t)

	mine, err := w.svc.IntrospectToken(t.Context(), w.tenant.ID, refreshTestClient, token)
	require.NoError(t, err)
	other, err := w.svc.IntrospectToken(t.Context(), w.tenant.ID, "some-other-api", token)
	require.NoError(t, err)

	assert.True(t, mine.Active)
	assert.False(t, other.Active)
}
