package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (w *refreshWorld) introspectWithMethod(token, method string) (*model.IntrospectionResponse, error) {
	return w.svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, IsClientAuthenticated: true, ClientAuthMethod: method, TargetTokenString: token,
	})
}

// The perimeter calls a public client authenticated, because there is nothing to compare. Introspection is for the resource
// servers, which keep a secret, so the method of the client decides, and an empty one is taken as public.
func TestIntrospectClient_OnlyAClientWithASecretMayIntrospect(t *testing.T) {
	cases := map[string]struct {
		method string
		allow  bool
	}{
		"client_secret_basic": {string(model.AuthMethodClientSecretBasic), true},
		"client_secret_post":  {string(model.AuthMethodClientSecretPost), true},
		"none":                {string(model.AuthMethodNone), false},
		"not said":            {"", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, _, token := gatedWorld(t)

			got, err := w.introspectWithMethod(token, tc.method)

			if tc.allow {
				require.NoError(t, err)
				assert.True(t, got.Active)
				return
			}
			assert.Nil(t, got)
			require.ErrorIs(t, err, port.ErrInvalidClient)
			assert.ErrorIs(t, err, port.ErrClientNotAuthentic)
		})
	}
}

// A refused client learns nothing about the token, and the server reads nothing for it: no tenant, no revocation list, no user.
// The refusal is published with a reason of its own, and it is not also counted as an answered call.
func TestIntrospectClient_APublicClientIsRefusedBeforeAnythingIsRead(t *testing.T) {
	w, faulty, token := gatedWorld(t)
	faulty.userReads = 0
	faulty.revokedErr, faulty.tenantErr = errStorageDown, errStorageDown
	sink := &recordingEvent{}
	w.svc.event = sink

	_, err := w.introspectWithMethod(token, string(model.AuthMethodNone))

	require.ErrorIs(t, err, port.ErrInvalidClient)
	assert.NotErrorIs(t, err, port.ErrTemporarilyUnavailable, "it was refused before the storage was asked")
	assert.Zero(t, faulty.userReads)
	event := sink.only(t, model.IntrospectTokenFailedEvent)
	assert.Equal(t, reasonPublicClient, event.Reason)
	assert.Equal(t, refreshTestClient, event.ClientID)
	assert.Empty(t, sink.ofTypeIn(model.IntrospectTokenCalledEvent))
}

// A client that is not authenticated at all keeps its own reason, so the trail tells the two apart.
func TestIntrospectClient_AClientThatIsNotAuthenticatedKeepsItsOwnReason(t *testing.T) {
	w, _, token := gatedWorld(t)
	sink := &recordingEvent{}
	w.svc.event = sink

	_, err := w.introspect(token, false)

	require.ErrorIs(t, err, port.ErrInvalidClient)
	assert.Equal(t, reasonClientNotAuth, sink.only(t, model.IntrospectTokenFailedEvent).Reason)
}
