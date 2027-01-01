package port

import (
	"errors"
	"fmt"
	"strings"
)

// ValidationError collects the validation failures of a form, one message for each field. The key is the name of the form
// field, so a page can show each message next to its input.
type ValidationError struct {
	Fields map[string]string
}

// Compile-time check that ValidationError is an error.
var _ error = (*ValidationError)(nil)

// NewValidationError returns a ValidationError without any failures.
func NewValidationError() *ValidationError {
	return &ValidationError{
		Fields: make(map[string]string),
	}
}

// Add records a failure for a field. A second failure for the same field replaces the first.
func (e *ValidationError) Add(field, message string) {
	e.Fields[field] = message
}

// HasErrors reports whether at least one failure was added.
func (e *ValidationError) HasErrors() bool {
	return len(e.Fields) > 0
}

// Error joins the failures of all fields into one message.
func (e *ValidationError) Error() string {
	var errMsgs []string
	for field, msg := range e.Fields {
		errMsgs = append(errMsgs, fmt.Sprintf("%s: %s", field, msg))
	}
	return fmt.Sprintf("domain validation failed: %s", strings.Join(errMsgs, "; "))
}

var (
	// OAuth 2.0 and OpenID Connect errors (RFC 6749 section 5.2). Their text is the error code that is sent to the client.
	ErrInvalidGrant         = errors.New("invalid_grant")
	ErrInvalidRequest       = errors.New("invalid_request")
	ErrUnsupportedGrantType = errors.New("unsupported_grant_type")
	ErrInvalidClient        = errors.New("invalid_client")

	// PKCE refusals (RFC 7636). None of them holds a value from the request. The caller wraps them in the OAuth error they
	// map to: invalid_request at the authorization endpoint and invalid_grant at the token endpoint.
	ErrPKCEChallengeRequired = errors.New("code_challenge is required: this client must use PKCE")
	ErrPKCEMethodUnsupported = errors.New("code_challenge_method must be S256")
	ErrPKCEChallengeInvalid  = errors.New("code_challenge is not a base64url encoded SHA-256 digest (43 characters)")
	ErrPKCEMethodWithout     = errors.New("code_challenge_method was sent without a code_challenge")
	ErrPKCEVerifierMissing   = errors.New("code_verifier is required")
	ErrPKCEVerifierInvalid   = errors.New("code_verifier must be 43 to 128 characters of A-Z a-z 0-9 - . _ ~")
	ErrPKCEVerifierMismatch  = errors.New("code_verifier does not match the code_challenge")

	// ErrBusy is returned when the server has no capacity left to hash a password and does not queue more work. It is not a
	// wrong password: the caller must not count it as a failed attempt, and must not tell the user the password was wrong.
	ErrBusy = errors.New("the server is busy, try again shortly")
	// ErrRateLimited is returned when a request is refused because a limit was reached.
	ErrRateLimited = errors.New("too many requests")
	// ErrInvalidDPoPProof is returned when the DPoP proof of a request (RFC 9449) is missing, malformed, wrongly signed or not
	// made for this request.
	ErrInvalidDPoPProof = errors.New("invalid_dpop_proof")

	// Refusals that the audit events tell apart. The services wrap them with %w next to the OAuth error of the answer, so the
	// answer does not change. The trail reads them with errors.Is, and the text of each is the reason that it records. The
	// text is for the trail and for alerts, so it never holds a value from the request.

	// ErrClientDisabled is returned when the client, its group, its profile or its architecture context is switched off.
	// The authorization, PAR and token endpoints all return it.
	ErrClientDisabled = errors.New("client_disabled")
	// ErrInvalidScope is returned when the requested scopes are not allowed for the client.
	ErrInvalidScope = errors.New("invalid_scope")
	// ErrRequestURIInvalid is returned when a request_uri is malformed, expired or already used.
	ErrRequestURIInvalid = errors.New("request_uri_invalid")
	// ErrClientMismatch is returned when the client_id of a request is not the client that pushed the request.
	ErrClientMismatch = errors.New("client_mismatch")
	// ErrClientNotAuthentic is returned when an endpoint that requires client authentication (PAR, introspection) gets none.
	ErrClientNotAuthentic = errors.New("client_not_authenticated")

	// Refusals of a federated sign-in, at the callback from the external identity provider. The same rules as above apply to
	// the text: it is the reason that FederatedSignOnFailedEvent records, and it never holds a value from the request.

	// ErrFederationStateInvalid is returned when the state of the callback is unknown, already used, or was not started by the
	// browser that sent it. A forged or replayed callback ends here.
	ErrFederationStateInvalid = errors.New("state_invalid")
	// ErrFederationStateExpired is returned when the sign-in was started too long ago to be completed.
	ErrFederationStateExpired = errors.New("state_expired")
	// ErrFederationProviderUnavailable is returned when the identity provider of the sign-in cannot be found or is switched off.
	ErrFederationProviderUnavailable = errors.New("provider_unavailable")
	// ErrFederationTokenExchangeFailed is returned when the provider did not trade the authorization code for tokens.
	ErrFederationTokenExchangeFailed = errors.New("token_exchange_failed")
	// ErrFederationAssertionInvalid is returned when the ID token of the provider cannot be verified, or lacks a claim that is
	// needed (the subject, or the email of an account that is not linked yet).
	ErrFederationAssertionInvalid = errors.New("assertion_invalid")
	// ErrFederationEmailUnverified is returned when an account would be linked or created from an email that the provider
	// did not verify.
	ErrFederationEmailUnverified = errors.New("email_unverified")
	// ErrFederationNoMatchingAccount is returned when nobody has the email of the sign-in and the provider may not create accounts.
	ErrFederationNoMatchingAccount = errors.New("no_matching_account")

	// Refusals of a dynamic client registration (RFC 7591). The registration endpoint maps each to the error code of the RFC,
	// and DynamicClientRegistrationFailedEvent records its text as the reason. The same rules as above apply to the text.

	// ErrDCRDisabled is returned when the tenant does not offer registration, or has a mode that is not supported.
	ErrDCRDisabled = errors.New("registration_disabled")
	// ErrDCRStatementRequired is returned when the tenant requires a software statement and the request has none.
	ErrDCRStatementRequired = errors.New("software_statement_required")
	// ErrDCRStatementInvalid is returned when the signature of the software statement cannot be verified.
	ErrDCRStatementInvalid = errors.New("software_statement_invalid")
	// ErrDCRClientNameRequired is returned when the tenant requires a client_name and the request has none.
	ErrDCRClientNameRequired = errors.New("client_name_required")
	// ErrDCRPayloadInvalid is returned when a value of the request is too long or holds characters that are not allowed.
	ErrDCRPayloadInvalid = errors.New("payload_invalid")
	// ErrDCRAnchorNotConfigured is returned when the tenant requires a software statement anchor and has not set one.
	ErrDCRAnchorNotConfigured = errors.New("anchor_not_configured")
	// ErrDCRTargetUnknown is returned when the profile or group that the registration names does not exist or is malformed.
	ErrDCRTargetUnknown = errors.New("profile_or_group_unknown")
	// ErrDCRTargetDisabled is returned when the profile or group that the registration names is switched off.
	ErrDCRTargetDisabled = errors.New("profile_or_group_disabled")
	// ErrDCRPublicOnConfidential is returned when a public client is registered under a confidential profile.
	ErrDCRPublicOnConfidential = errors.New("public_client_on_confidential_profile")
	// ErrDCRRedirectNotAllowed is returned when a redirect URI is not in the whitelist of the group.
	ErrDCRRedirectNotAllowed = errors.New("redirect_not_registered")

	// Errors of local user registration.
	ErrPasswordTooShort     = errors.New("password must be at least 8 characters long")
	ErrRegistrationDisabled = errors.New("registration is disabled for this identity provider context")
	ErrInputTooLong         = errors.New("registration input parameter exceeds maximum permitted length")
	ErrInvalidCharacters    = errors.New("registration input contains unauthorized character profiles")

	// ErrTemporarilyUnavailable marks a request the server could not answer because it could not find out what it needed to (the
	// storage failed). It is neither a refusal nor an answer: the caller is told to retry, and is never told a token is active or
	// inactive on the strength of it. The error it wraps is for the log and not for the client.
	ErrTemporarilyUnavailable = errors.New("temporarily_unavailable")

	// Errors of objects that do not exist, or that cannot be used as they are.
	ErrTenantNotFound             = errors.New("tenant not found")
	ErrApplicationNotFound        = errors.New("application not found")
	ErrGroupNotFound              = errors.New("application group not found")
	ErrProfileNotFound            = errors.New("application profile not found")
	ErrSessionNotFound            = errors.New("session not found")
	ErrUserProfileNotFound        = errors.New("user profile not found")
	ErrPasswordCredentialNotFound = errors.New("password credential not found")
	ErrIdentityNotFound           = errors.New("identity not found")
	ErrInteractionSessionNotFound = errors.New("interaction session not found")
	ErrPartitionNotFound          = errors.New("partition not found")
	ErrIdentityProviderNotFound   = errors.New("identity provider not found")
	ErrIdentityProviderDisabled   = errors.New("identity provider is disabled")
	// ErrSigningKeyConflict is returned when a tenant already has an active signing key of the algorithm that is being
	// inserted. Another node created the keys of the tenant first, and its keys are the ones to use.
	ErrSigningKeyConflict = errors.New("an active signing key of this algorithm already exists")
	// ErrTenantDEKExists is returned when the data encryption key of a tenant is already set. Another node created it first,
	// and the signing keys in storage are encrypted with that key.
	ErrTenantDEKExists = errors.New("the data encryption key of this tenant already exists")
	// ErrDEKChanged is returned when the data encryption key of a tenant was replaced after the caller read it. What the
	// caller encrypted with the old key must not be stored, because nothing could open it. The caller reads the key again
	// and retries.
	ErrDEKChanged               = errors.New("the data encryption key of this tenant changed")
	ErrAliasAlreadyExists       = errors.New("identity provider alias already in use")
	ErrUserProfileAlreadyExists = errors.New("user profile with this identifier already exists")
	ErrEmailAlreadyExists       = errors.New("email address already in use")
	ErrUsernameAlreadyExists    = errors.New("username already in use")
	ErrExternalEmailNotVerified = errors.New("external email not verified")

	// Errors of the administrative console.

	// ErrSystemManaged is returned when an operation targets an object that the bootstrap service created and protects.
	ErrSystemManaged = errors.New("this object is managed by the system and cannot be modified this way")
	// ErrTenantInactive is returned when a sign-in, token or session operation targets a tenant that an administrator has
	// deactivated. Every entry point of the domain services checks it, not only the HTTP edge.
	ErrTenantInactive = errors.New("this tenant is not active")
	// ErrForbidden is returned when the acting administrator may not touch the object, for example one of another tenant.
	ErrForbidden = errors.New("you are not allowed to do this")
	// ErrLastAdministrator is returned when an action would leave the console without an administrator who can sign in.
	ErrLastAdministrator = errors.New("this would remove the last administrator who can sign in")
	// ErrOwnAccount is returned when an administrator tries to block, deactivate or delete their own account.
	ErrOwnAccount = errors.New("you cannot do this to your own account")
	// ErrLastSignInMethod is returned when removing a link would leave a user without any way to sign in.
	ErrLastSignInMethod = errors.New("a user must keep at least one sign-in method")
	// ErrInUse is returned when an object cannot be removed because other objects still reference it.
	ErrInUse = errors.New("object is still in use by other objects")
	// ErrAlreadyExists is returned when a unique name or identifier is already taken.
	ErrAlreadyExists = errors.New("an object with this name already exists")
)
