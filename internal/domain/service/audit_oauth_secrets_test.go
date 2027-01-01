package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Whatever the flow, an event holds no credential. This walks a whole sign-in (authorize, code, tokens, refresh, a replay, a
// refused request) and looks for every secret that flow handled in every field of every event it published, as it would be
// stored and as it would be logged.
func TestAudit_NoSecretOfTheFlowIsInAnyEventOfTheFlow(t *testing.T) {
	w := newRefreshWorld(t)
	w.allowSessionRevocation(t)
	sink := &recordingEvent{}
	w.svc.event = sink
	first := w.signIn("openid", "offline_access") // a code that was stored with no challenge, as before PKCE was required
	second, err := w.refresh(first.RefreshToken)
	require.NoError(t, err)
	w.pkceProfile(t, true, true)
	authorized, err := w.authorize(pkceChallenge, "S256")
	require.NoError(t, err)
	code := w.issuedCode(t, authorized.RedirectURL).Code
	_, _ = w.refresh(first.RefreshToken) // the replay
	_, _ = w.svc.ExchangeCodeForTokens(context.Background(), port.ExchangeCodeForTokensCommand{
		TenantID: w.tenant.ID, ClientID: refreshTestClient, Code: "guess-of-a-code", CodeVerifier: pkceVerifier,
		Application: w.app, ApplicationProfile: w.profile, ApplicationGroup: w.group,
	})

	secrets := []string{
		code, pkceVerifier, "guess-of-a-code", "state-0123456789-abcdef",
		first.AccessToken, first.IDToken, first.RefreshToken, second.AccessToken, second.IDToken, second.RefreshToken,
	}
	require.NotEmpty(t, sink.events)
	for _, e := range sink.events {
		stored, err := json.Marshal(e.Sanitized())
		require.NoError(t, err)
		for _, secret := range secrets {
			if secret == "" {
				continue
			}
			assert.NotContains(t, string(stored), secret, "%s holds a credential of the flow", e.Type)
			if len(secret) > 12 {
				assert.NotContains(t, string(stored), secret[:12], "%s holds the start of a credential of the flow", e.Type)
			}
		}
		assert.False(t, strings.Contains(string(stored), "eyJ"), "%s holds something shaped like a token", e.Type)
	}
}

// The classes are decided by the name of the event, so a success must be the kept-longer class and a refusal the noisy one.
func TestAudit_TheOAuthSuccessesAreStandardAndTheirRefusalsAreNoisy(t *testing.T) {
	for _, kind := range []model.AuditEventType{
		model.RequestAuthorizationCodeEvent, model.PushedAuthorizationRequestEvent, model.IssueTokenEvent,
	} {
		assert.Equal(t, model.AuditRetentionStandard, kind.RetentionClass(), kind)
	}
	for _, kind := range []model.AuditEventType{model.AuthorizationDeniedEvent, model.IssueTokenFailedEvent} {
		assert.Equal(t, model.AuditRetentionNoisy, kind.RetentionClass(), kind)
	}
}
