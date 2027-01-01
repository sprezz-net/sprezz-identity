package http

import (
	"encoding/json"
	"net/http"
	"testing"

	"sprezz-identity/internal/domain/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A resource server is told about the tokens that name it, with the members of RFC 7662: client_id and not azp, and aud.
func TestIntrospectEndToEnd_AResourceServerNamedInTheAudienceIsAnswered(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()
	w.audience = []any{"c1", introspectorClient}

	rec := w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant")

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var members map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &members))
	assert.Equal(t, true, members["active"])
	assert.Equal(t, "c1", members["client_id"], "the client the token was issued to, by the name of RFC 7662")
	assert.NotContains(t, members, "azp")
	assert.ElementsMatch(t, []any{"c1", introspectorClient}, members["aud"].([]any))
}

// One that the token does not name is answered as for an unknown token: nothing of the token, and not even that it exists.
func TestIntrospectEndToEnd_AResourceServerThatIsNotNamedLearnsNothing(t *testing.T) {
	for name, audience := range map[string]any{
		"another audience": []any{"c1", "some-other-api"},
		"no audience":      nil,
		"a string":         "some-other-api",
	} {
		t.Run(name, func(t *testing.T) {
			w := newUserinfoWorld(t)
			w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
			w.trustSecret()
			w.audience = audience

			rec := w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant")

			require.Equal(t, http.StatusOK, rec.Code)
			assert.JSONEq(t, `{"active":false}`, rec.Body.String())
		})
	}
}

// The client the token was issued to is always told about its own token, whatever the audience says.
func TestIntrospectEndToEnd_TheClientOfTheTokenIsAnswered(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, "c1", model.AuthMethodClientSecretBasic)
	w.trustSecret()
	w.audience = nil

	rec := w.introspectAs("c1", introspectorSecret, "token-of-this-tenant")

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"active":true`)
}
