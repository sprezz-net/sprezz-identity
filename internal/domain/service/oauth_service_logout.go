package service

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// logoutTarget identifies the session a logout request ends.
type logoutTarget struct {
	sessionID   string
	subjectID   string
	partitionID int64
	// audiences are the clients the verified id_token_hint was issued to; empty when there is no usable hint.
	audiences []string
	// hintOwnsSession is whether a verified id_token_hint names the very session the browser presented. Only then is
	// the request known to come from the signed-in user's own session, and not from whoever holds a token.
	hintOwnsSession bool
}

// resolveLogoutTarget picks the session to end. A verified id_token_hint wins over the cookie session; its sid is
// the SSO session ID, and its sub the user. Without either, the target is empty and nothing is revoked.
func (s *OAuthService) resolveLogoutTarget(cmd port.LogoutRequestCommand) logoutTarget {
	var target logoutTarget
	if cmd.ActiveSession != nil {
		target = logoutTarget{
			sessionID:   cmd.ActiveSession.ID.String(),
			subjectID:   cmd.ActiveSession.UserProfileID.String(),
			partitionID: cmd.ActiveSession.PartitionID,
		}
	}

	if cmd.IDTokenHint == "" {
		return target
	}
	// The hint is an ID token this server issued, often long ago (the user signs out hours after signing in), so an
	// expired one is accepted; the signature and the key are still checked.
	claims, err := s.crypto.VerifyLogoutHint(cmd.IDTokenHint)
	if err != nil {
		return target
	}
	target.audiences = claimAudiences(claims["aud"])
	sid, _ := claims["sid"].(string)
	sub, _ := claims["sub"].(string)
	if sid == "" || sub == "" {
		return target
	}
	target.hintOwnsSession = cmd.ActiveSession != nil && cmd.ActiveSession.ID.String() == sid
	if target.sessionID != sid {
		target.partitionID = 0 // the hint does not say which partition; the default cookie is cleared
	}
	target.sessionID = sid
	target.subjectID = sub
	return target
}

// logoutNeedsAnswer is whether the End-User has to be asked before a session is ended (RP-Initiated Logout 1.0,
// section 2: the OP MUST ask when no id_token_hint was provided, or when the one supplied does not belong to the current
// OP session). A hint that fails verification is no hint, and a hint that names some other session is not the session of
// this browser. When there is no session to end there is nothing to ask about: the request only sends the browser on.
func logoutNeedsAnswer(cmd port.LogoutRequestCommand, target logoutTarget) bool {
	return !cmd.Confirmed && target.sessionID != "" && !target.hintOwnsSession
}

// claimAudiences reads the aud claim of a verified token, which is a string or a list of strings.
func claimAudiences(raw any) []string {
	switch aud := raw.(type) {
	case string:
		if aud != "" {
			return []string{aud}
		}
	case []string:
		return aud
	case []any:
		out := make([]string, 0, len(aud))
		for _, item := range aud {
			if str, ok := item.(string); ok && str != "" {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

// logoutClientID names the client an end-session request is made for. The audience of the verified hint is trusted;
// the client_id parameter is not, so when both are present they must agree, and a request they split on has no client.
func logoutClientID(requested string, audiences []string) string {
	switch {
	case len(audiences) == 0:
		return requested
	case requested == "":
		return audiences[0]
	case slices.Contains(audiences, requested):
		return requested
	default:
		return ""
	}
}

// resolvePostLogoutURI returns the post_logout_redirect_uri when the client it is made for has registered it in its
// group and the tenant allows it, and an empty string otherwise (the caller falls back to the tenant default). A
// request that names no client, or one that is unknown or disabled, never gets to choose where the browser goes.
func (s *OAuthService) resolvePostLogoutURI(ctx context.Context, tenant *model.Tenant, cmd port.LogoutRequestCommand, audiences []string) string {
	if cmd.PostLogoutRedirectURI == "" {
		return ""
	}
	var group *model.ApplicationGroup
	if clientID := logoutClientID(cmd.ClientID, audiences); clientID != "" {
		app, _, resolved, err := s.storage.GetApplicationByClientID(ctx, cmd.TenantID, clientID)
		if err == nil && app != nil && app.IsEnabled && resolved != nil && resolved.IsEnabled {
			group = resolved
		}
	}
	if err := s.validator.ValidatePostLogoutRedirect(ctx, tenant, group, cmd.PostLogoutRedirectURI); err != nil {
		slog.Error("ProcessLogoutRequest: post_logout_redirect_uri is not accepted", "uri", cmd.PostLogoutRedirectURI, "err", err)
		s.auditRedirectRefused(ctx, tenant, logoutClientID(cmd.ClientID, audiences), redirectKindPostLogout, cmd.PostLogoutRedirectURI, err)
		return ""
	}
	return cmd.PostLogoutRedirectURI
}

// endLoggedOutSession ends the server-side session of a sign-off, which is what makes the sign-out real: the cookie is
// worthless afterwards. The sign-off is published either way. One that could not end the session is a failure with a
// warning, because the person believes they are signed out.
//
// The client is named only when a verified id_token_hint says which it is: the client_id parameter is whatever the request
// chose to send, and a sign-off is not recorded against a client on the word of the caller.
func (s *OAuthService) endLoggedOutSession(ctx context.Context, tenant *model.Tenant, cmd port.LogoutRequestCommand, target logoutTarget) {
	sessionUUID, parseErr := uuid.Parse(target.sessionID)
	ended := parseErr == nil
	if ended {
		if err := s.ssoUseCase.RevokeSession(ctx, cmd.TenantID, sessionUUID); err != nil {
			ended = false
			slog.Error("ProcessLogoutRequest: failed to revoke SSO session", "session_id", target.sessionID, "err", err)
		}
	}
	clientID := ""
	if len(target.audiences) > 0 {
		clientID = logoutClientID(cmd.ClientID, target.audiences)
	}
	port.PublishAudit(ctx, s.event, signOff{
		tenant: tenant, tenantID: cmd.TenantID, subject: target.subjectID, sessionID: target.sessionID, clientID: clientID,
		via: signOffViaEndSession, ended: ended,
		details: map[string]string{"confirmed": confirmedDetail(cmd.Confirmed), "hint_owns_session": confirmedDetail(target.hintOwnsSession)},
	}.event())
}

// ProcessLogoutRequest completely orchestrates specification-driven OIDC Single Sign-Out workflows,
// invalidating native persistence sessions, querying active client session footprints,
// and triggering non-blocking asynchronous backchannel logout propagations strictly to active apps.
func (s *OAuthService) ProcessLogoutRequest(ctx context.Context, cmd port.LogoutRequestCommand) (*port.LogoutExecutionResult, error) {
	tenant, err := s.storage.ResolveTenantByUUID(ctx, cmd.TenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: tenant unresolvable: %w", err)
	}

	// 1. Establish which session to end: the verified id_token_hint takes priority over the cookie session.
	target := s.resolveLogoutTarget(cmd)
	if logoutNeedsAnswer(cmd, target) {
		return &port.LogoutExecutionResult{ConfirmationRequired: true}, nil
	}
	partitionID := target.partitionID
	subjectID := target.subjectID
	targetSessionID := target.sessionID

	var frontChannelURIs []string

	// 2. Perform targeted session teardown and trigger out-of-band fan-outs if the session is known
	if subjectID != "" && targetSessionID != "" {
		s.endLoggedOutSession(ctx, tenant, cmd, target)

		// Targetted client sessions lookup: Fetch only client applications used during this specific lifecycle
		applications, err := s.storage.GetApplicationsLogoutContextBySession(ctx, cmd.TenantID, targetSessionID)
		if err == nil {
			now := s.clock.Now()
			for _, app := range applications {
				// Back-channel single sign-out: Dispatch concurrent out-of-band requests asynchronously
				if app.BackChannelLogoutURI != "" {
					// Authoritatively verify the database string against the whitelist before firing the request
					if err := s.validator.ValidateRedirect(ctx, tenant, nil, app.BackChannelLogoutURI); err != nil {
						slog.Error("ProcessLogoutRequest: JIT validation failed for stored BackChannelLogoutURI. Dropping request loop.",
							"client_id", app.ClientID, "malicious_url", app.BackChannelLogoutURI, "err", err)
					} else {
						logoutToken, err := s.crypto.SignLogoutToken(ctx, model.LogoutTokenClaims{
							TokenID:   uuid.NewString(),
							Issuer:    tenant.GetBaseURI(),
							Subject:   subjectID,
							Audience:  app.ClientID,
							IssuedAt:  now.Unix(),
							SessionID: targetSessionID,
						}, app.SigningAlgorithm)

						if err == nil && s.notifier != nil {
							// Non-blocking asynchronous routine isolates thread execution times
							go func(uri, token string) {
								_ = s.notifier.SendBackChannelLogout(context.Background(), uri, token)
							}(app.BackChannelLogoutURI, logoutToken)
						}
					}
				}

				// Front-channel single sign-out: Harvest iframe targets for delivery projection
				if app.FrontChannelLogoutURI != "" {
					// Authoritatively verify the database string against the whitelist before rendering
					if err := s.validator.ValidateRedirect(ctx, tenant, nil, app.FrontChannelLogoutURI); err != nil {
						slog.Error("ProcessLogoutRequest: JIT validation failed for stored FrontChannelLogoutURI. Dropping iframe element.",
							"client_id", app.ClientID, "malicious_url", app.FrontChannelLogoutURI, "err", err)
					} else {
						// Only harvest the iframe target if it is completely safe and whitelisted
						frontChannelURIs = append(frontChannelURIs, app.FrontChannelLogoutURI)
					}
				}
			}
		}
	}

	// 3. Calculate spec-compliant post-logout landing target destination URI
	targetURL := s.resolvePostLogoutURI(ctx, tenant, cmd, target.audiences)
	if targetURL == "" {
		targetURL = tenant.Config.DefaultRedirectURI
	}
	if targetURL == "" {
		targetURL = port.RouteWebLogin
	}

	if cmd.State != "" && targetURL != "/" {
		if strings.Contains(targetURL, "?") {
			targetURL += "&state=" + url.QueryEscape(cmd.State)
		} else {
			targetURL += "?state=" + url.QueryEscape(cmd.State)
		}
	}

	// 4. Delegate cookie removal calculations entirely to the ssoUseCase port boundary
	cookieIntent, err := s.ssoUseCase.BuildSessionCookie(ctx, port.CookieIntentCommand{
		TenantID:       cmd.TenantID,
		PartitionID:    partitionID,
		LifecycleStage: "clear",
		RequestHost:    cmd.RequestHost,
	})
	if err != nil {
		return nil, fmt.Errorf("oauth_service: cookie clearance allocation failed: %w", err)
	}

	return &port.LogoutExecutionResult{
		PostLogoutRedirectURI:  targetURL,
		FrontChannelLogoutURIs: frontChannelURIs,
		HasCookieIntent:        true,
		CookieName:             cookieIntent.CookieName,
		CookieValue:            cookieIntent.CookieValue,
		CookieMaxAge:           cookieIntent.MaxAge,
		CookieSecure:           cookieIntent.Secure,
	}, nil
}
