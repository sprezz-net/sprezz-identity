package http

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	introspectorClient = "resource-server"
	introspectorSecret = "s3cret"
	publicClient       = "browser-app"
)

// withClient adds a client of the tenant that authenticates with the given method. A secret makes it confidential.
func (w *userinfoWorld) withClient(t *testing.T, clientID string, method model.TokenEndpointAuthMethod) {
	t.Helper()
	ctx := context.Background()
	profile := model.ApplicationProfile{
		ID: uuid.New(), TenantID: w.tenant.ID, ProfileName: clientID, IsEnabled: true, TokenEndpointAuthMethod: method,
	}
	group := model.ApplicationGroup{ID: uuid.New(), TenantID: w.tenant.ID, GroupName: clientID, IsEnabled: true}
	require.NoError(t, w.storage.CreateApplicationProfile(ctx, w.tenant.ID, profile))
	require.NoError(t, w.storage.CreateApplicationGroup(ctx, w.tenant.ID, group))
	app := model.Application{
		ID: uuid.New(), TenantID: w.tenant.ID, ProfileID: profile.ID, GroupID: group.ID, ClientID: clientID, ApplicationName: clientID, IsEnabled: true,
	}
	if method != model.AuthMethodNone {
		hash := "hash-of-" + introspectorSecret
		app.ClientSecretHash = &hash
	}
	require.NoError(t, w.storage.CreateApplication(ctx, w.tenant.ID, app))
}

func (w *userinfoWorld) introspectAs(clientID, secret, token string) *httptest.ResponseRecorder {
	form := "token=" + token
	if secret == "" {
		form += "&client_id=" + clientID // a public client says who it is, and proves nothing
	}
	req := httptest.NewRequest(http.MethodPost, port.RouteIntrospect, strings.NewReader(form))
	req.Host = userinfoHost
	req.Header.Set(model.HeaderContentType, model.ContentTypeFormUrlEncoded)
	if secret != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret)))
	}
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return rec
}

func (w *userinfoWorld) trustSecret() {
	w.crypto.CompareCredentialMock.Optional().Set(func(hash, plain string) (bool, error) {
		return hash == "hash-of-"+plain, nil
	})
	w.crypto.CompareAgainstDummyMock.Optional().Return()
}

// A resource server that authenticates with its secret is answered, and what is answered about a blocked user is inactive.
func TestIntrospectEndToEnd_AClientWithASecretIsAnswered(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()
	w.audience = []any{"c1", introspectorClient} // the group of the client c1 names the resource server

	rec := w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant")

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got model.IntrospectionResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.True(t, got.Active)

	w.change(t, func(u *model.UserProfile) { u.Blocked = true })
	rec = w.introspectAs(introspectorClient, introspectorSecret, "token-of-this-tenant")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"active":false}`, rec.Body.String())
}

// A public client is itself and nothing else, and the perimeter lets it through as authenticated. Introspection does not.
func TestIntrospectEndToEnd_APublicClientIsRefusedWithAChallenge(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, publicClient, model.AuthMethodNone)

	rec := w.introspectAs(publicClient, "", "token-of-this-tenant")

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Equal(t, clientAuthChallenge, rec.Header().Get("WWW-Authenticate"))
	assert.Contains(t, rec.Body.String(), "invalid_client")
	assert.NotContains(t, rec.Body.String(), "active")
}

func TestIntrospectEndToEnd_AWrongSecretIsRefusedByThePerimeter(t *testing.T) {
	w := newUserinfoWorld(t)
	w.withClient(t, introspectorClient, model.AuthMethodClientSecretBasic)
	w.trustSecret()

	rec := w.introspectAs(introspectorClient, "not-the-secret", "token-of-this-tenant")

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, clientAuthChallenge, rec.Header().Get("WWW-Authenticate"))
}
