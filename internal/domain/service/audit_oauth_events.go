package service

import (
	"context"
	"errors"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// What the events of the OAuth flows hold, and what they never hold. They hold identifiers: the client, the subject, the
// family of a refresh token, the jti of an access token, the session. They never hold a credential or a handle that is one:
// an authorization code, a request_uri, an access, ID or refresh token, a client secret, a DPoP proof. The nonce and the
// state of a request are not recorded either. model.AuditEvent.Sanitized is the second line of defence, not the first.

// Where a refusal at the authorization endpoint happened, for details.kind of an AuthorizationDeniedEvent.
const (
	deniedKindAuthorize = "authorize"
	deniedKindPAR       = "par"
)

// The reasons of an AuthorizationDeniedEvent and an IssueTokenFailedEvent. They are codes, so that an alert can match on
// them. The refusals that have an event of their own (a redirect that is not registered, PKCE, DPoP, a replayed refresh
// token) are not repeated here.
const (
	reasonInvalidClient     = "invalid_client"
	reasonClientDisabled    = "client_disabled"
	reasonInvalidRequest    = "invalid_request"
	reasonInvalidScope      = "invalid_scope"
	reasonInvalidGrant      = "invalid_grant"
	reasonRequestURIInvalid = "request_uri_invalid"
	reasonClientMismatch    = "client_mismatch"
	reasonClientNotAuth     = "client_not_authenticated"
	reasonPKCEVerifier      = "pkce_verifier_refused"
	reasonUnsupportedGrant  = "unsupported_grant_type"
)

// errRefreshTokenReuse marks the refusal of a refresh token that was replayed. It is a RefreshTokenReuseDetectedEvent of its
// own, and critical, so it is not an IssueTokenFailedEvent as well.
var errRefreshTokenReuse = errors.New("refresh token reuse")

// hasOwnEvent says whether a refusal is already published as an event of its own, so that it is not published twice.
func hasOwnEvent(err error) bool {
	return errors.Is(err, errRefreshTokenReuse) || // RefreshTokenReuseDetectedEvent
		errors.Is(err, port.ErrInvalidDPoPProof) || // DPoPProofRejectedEvent
		errors.Is(err, port.ErrPKCEChallengeRequired) || errors.Is(err, port.ErrPKCEMethodUnsupported) ||
		errors.Is(err, port.ErrPKCEChallengeInvalid) || errors.Is(err, port.ErrPKCEMethodWithout) || // PKCEValidationFailedEvent
		errors.Is(err, ErrInvalidRedirectURI) || errors.Is(err, ErrClientRedirectNotAllowed) || errors.Is(err, ErrRedirectNotAllowed) // RedirectURIRejectedEvent
}

// isVerifierRefusal is a refusal of the code_verifier at the token endpoint. It is not an event of its own: the check of the
// challenge at /authorize is, and the verifier is the other half of it.
func isVerifierRefusal(err error) bool {
	return errors.Is(err, port.ErrPKCEVerifierMissing) || errors.Is(err, port.ErrPKCEVerifierInvalid) || errors.Is(err, port.ErrPKCEVerifierMismatch)
}

// protocolReason is the class of an OAuth refusal as a code, or empty for an error that is not one: a fault of the server is
// not an attack, and must not look like one in the trail.
func protocolReason(err error) string {
	switch {
	case errors.Is(err, port.ErrInvalidClient):
		return reasonInvalidClient
	case errors.Is(err, port.ErrInvalidGrant):
		return reasonInvalidGrant
	case errors.Is(err, port.ErrInvalidRequest):
		return reasonInvalidRequest
	case errors.Is(err, port.ErrUnsupportedGrantType):
		return reasonUnsupportedGrant
	default:
		return ""
	}
}

// tokenRefusalReason names why a token request was refused, or is empty when it is not published as one.
func tokenRefusalReason(err error) string {
	if err == nil || hasOwnEvent(err) {
		return ""
	}
	if isVerifierRefusal(err) {
		return reasonPKCEVerifier
	}
	return protocolReason(err)
}

// refinedReason makes a reason more exact where the sentence of the error says more than its class does. The sentences are
// the ones of this package and hold nothing that a client sent.
func refinedReason(reason string, err error) string {
	message := err.Error()
	switch {
	case strings.Contains(message, "is disabled"), strings.Contains(message, "deactivated"):
		return reasonClientDisabled
	case strings.Contains(message, "requested scopes deviate"):
		return reasonInvalidScope
	case strings.Contains(message, "request_uri"):
		return reasonRequestURIInvalid
	case strings.Contains(message, "client_id mismatch"):
		return reasonClientMismatch
	case strings.Contains(message, "mandate client authentication"):
		return reasonClientNotAuth
	}
	return reason
}

func clientActor(clientID string) port.AuditActor {
	if clientID == "" {
		return port.AuditActor{Kind: model.AuditActorAnonymous}
	}
	return port.AuditActor{Kind: model.AuditActorClient, ID: clientID}
}

// auditAuthorizationDenied publishes a refusal of an authorization or pushed request, unless it has an event of its own or is
// not a refusal. The actor is the client that asked, as sent: an unknown client is not an identity, but a name that an
// attacker chose is exactly what an investigator looks for, and it is cleaned and cut like everything else.
func (s *OAuthService) auditAuthorizationDenied(ctx context.Context, tenantID uuid.UUID, clientID, kind string, err error) {
	if err == nil || s.event == nil || hasOwnEvent(err) {
		return
	}
	reason := protocolReason(err)
	if reason == "" {
		return
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID: tenantID,
		Type:     model.AuthorizationDeniedEvent,
		Outcome:  model.AuditOutcomeDenied,
		Severity: model.AuditSeverityNotice,
		Actor:    clientActor(clientID),
		ClientID: clientID,
		Reason:   refinedReason(reason, err),
		Details:  map[string]string{"kind": kind},
	})
}
