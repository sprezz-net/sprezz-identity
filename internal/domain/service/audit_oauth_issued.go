package service

import (
	"context"
	"strconv"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// auditCodeIssued publishes an authorization code that was issued. The code is the credential and is not recorded, nor is the
// state or the nonce. What is: who asked, for whom the code is, what it may be traded for, and whether it is bound to a
// PKCE challenge (a public client that is not is already an event of its own).
func (s *OAuthService) auditCodeIssued(ctx context.Context, tenant *model.Tenant, session model.AuthorizationCodeSession) {
	port.PublishAudit(ctx, s.event, auditTenant(tenant, port.AuditEvent{
		Type:     model.RequestAuthorizationCodeEvent,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityInfo,
		Actor:    clientActor(session.ClientID),
		Target:   port.AuditTarget{Kind: "user", ID: session.Subject},
		ClientID: session.ClientID,
		ACR:      session.ACRValues,
		Details: map[string]string{
			"scopes":       strings.Join(session.Scopes, " "),
			"pkce":         strconv.FormatBool(session.CodeChallenge != ""),
			"session_id":   session.SessionID,
			"provider":     session.IdentityProviderAlias,
			"redirect_uri": model.SanitizeAuditURL(session.RedirectURI),
		},
	}))
}

// auditPushedRequest publishes a pushed authorization request that was accepted. The request_uri it hands back is a
// one-time handle to the request, like a code, and is not recorded.
func (s *OAuthService) auditPushedRequest(ctx context.Context, tenant *model.Tenant, record model.PushedAuthorizationRequest) {
	port.PublishAudit(ctx, s.event, auditTenant(tenant, port.AuditEvent{
		Type:     model.PushedAuthorizationRequestEvent,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityInfo,
		Actor:    clientActor(record.ClientID),
		ClientID: record.ClientID,
		Details: map[string]string{
			"scopes":       strings.Join(record.Scopes, " "),
			"pkce":         strconv.FormatBool(record.CodeChallenge != ""),
			"redirect_uri": model.SanitizeAuditURL(record.RedirectURI),
		},
	}))
}

// issuedTokens is what an IssueTokenEvent says about tokens that were issued. It holds the identifiers of what was made and
// never the tokens themselves, nor a hash of them.
type issuedTokens struct {
	grant     model.GrantType
	clientID  string
	subject   string
	machine   bool
	scopes    []string
	audiences []string
	jti       string
	family    string
	sessionID string
	bound     bool
	idToken   bool
	refresh   bool
	expiresIn int64
	extra     map[string]string
}

// auditTokensIssued publishes an IssueTokenEvent. One event for every grant: details.grant_type tells them apart, so "every
// token ever issued" is one query. The actor is the client; the target is the user, and there is none for a machine token,
// whose subject is the client itself.
func (s *OAuthService) auditTokensIssued(ctx context.Context, tenant *model.Tenant, t issuedTokens) {
	details := map[string]string{
		"grant_type":   string(t.grant),
		"scopes":       strings.Join(t.scopes, " "),
		"audiences":    strings.Join(t.audiences, " "),
		"jti":          t.jti,
		"dpop_bound":   strconv.FormatBool(t.bound),
		"id_token":     strconv.FormatBool(t.idToken),
		"refresh":      strconv.FormatBool(t.refresh),
		"expires_in":   strconv.FormatInt(t.expiresIn, 10),
		"token_family": t.family,
	}
	if t.sessionID != "" {
		details["session_id"] = t.sessionID
	}
	for k, v := range t.extra {
		details[k] = v
	}
	event := auditTenant(tenant, port.AuditEvent{
		Type:     model.IssueTokenEvent,
		Outcome:  model.AuditOutcomeSuccess,
		Severity: model.AuditSeverityInfo,
		Actor:    clientActor(t.clientID),
		ClientID: t.clientID,
		Details:  details,
	})
	if !t.machine {
		event.Target = port.AuditTarget{Kind: "user", ID: t.subject}
	}
	port.PublishAudit(ctx, s.event, event)
}

// auditTokenRefused publishes a token request that was refused, as an IssueTokenFailedEvent with the grant and a code. It
// does nothing for a refusal that is an event of its own (DPoP, and the replay of a refresh token) or for a failure that is
// not a refusal. The error is returned unchanged, so that it can be used as `return nil, s.auditTokenRefused(...)`.
func (s *OAuthService) auditTokenRefused(ctx context.Context, tenant *model.Tenant, clientID string, grant model.GrantType, err error) error {
	reason := tokenRefusalReason(err)
	if reason == "" || s.event == nil {
		return err
	}
	port.PublishAudit(ctx, s.event, auditTenant(tenant, port.AuditEvent{
		Type:     model.IssueTokenFailedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    clientActor(clientID),
		ClientID: clientID,
		Reason:   refinedReason(reason, err),
		Details:  map[string]string{"grant_type": string(grant)},
	}))
	return err
}
