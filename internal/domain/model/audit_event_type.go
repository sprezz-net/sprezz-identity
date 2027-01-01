package model

// AuditSchemaVersion is the version of the shape of an audit event. A collector reads it to know what to expect. It is
// raised when a field changes meaning, never when one is added.
const AuditSchemaVersion = 1

// AuditEventType names what happened. The names are a registry: a name is never reused for something else and never
// renamed, because collectors, alerts and stored rows refer to them. Every name ends in Event.
type AuditEventType string

// Authentication, sessions and the profile of a person.
const (
	SignOnEvent                     AuditEventType = "SignOnEvent"
	SignOnFailedEvent               AuditEventType = "SignOnFailedEvent"
	AccountLockedEvent              AuditEventType = "AccountLockedEvent"
	AccountUnlockedEvent            AuditEventType = "AccountUnlockedEvent"
	SignOffEvent                    AuditEventType = "SignOffEvent"
	SessionExpiredEvent             AuditEventType = "SessionExpiredEvent"
	SessionRevokedEvent             AuditEventType = "SessionRevokedEvent"
	FederatedSignOnEvent            AuditEventType = "FederatedSignOnEvent"
	FederatedSignOnFailedEvent      AuditEventType = "FederatedSignOnFailedEvent"
	SignUpEvent                     AuditEventType = "SignUpEvent"
	SignUpFailedEvent               AuditEventType = "SignUpFailedEvent"
	StepUpAuthenticationEvent       AuditEventType = "StepUpAuthenticationEvent"
	BackChannelLogoutSentEvent      AuditEventType = "BackChannelLogoutSentEvent"
	FrontChannelLogoutEvent         AuditEventType = "FrontChannelLogoutEvent"
	PasswordResetRequestedEvent     AuditEventType = "PasswordResetRequestedEvent"
	ChangePasswordEvent             AuditEventType = "ChangePasswordEvent"
	ChangeProfileAttributeEvent     AuditEventType = "ChangeProfileAttributeEvent"
	ChangeEmailEvent                AuditEventType = "ChangeEmailEvent"
	VerifyEmailEvent                AuditEventType = "VerifyEmailEvent"
	LinkIdentityEvent               AuditEventType = "LinkIdentityEvent"
	UnlinkIdentityEvent             AuditEventType = "UnlinkIdentityEvent"
	UserBlockedEvent                AuditEventType = "UserBlockedEvent"
	UserUnblockedEvent              AuditEventType = "UserUnblockedEvent"
	UserDeletedEvent                AuditEventType = "UserDeletedEvent"
	ConsentGrantedEvent             AuditEventType = "ConsentGrantedEvent"
	ConsentRevokedEvent             AuditEventType = "ConsentRevokedEvent"
	RequestAuthorizationCodeEvent   AuditEventType = "RequestAuthorizationCodeEvent"
	AuthorizationDeniedEvent        AuditEventType = "AuthorizationDeniedEvent"
	PushedAuthorizationRequestEvent AuditEventType = "PushedAuthorizationRequestEvent"
)

// OAuth 2.0 and OpenID Connect.
const (
	// IssueTokenEvent is every issuance of tokens, whatever the grant: details.grant_type says which (authorization_code,
	// refresh_token, client_credentials or token exchange). One event per action, so that "every token ever issued" is one
	// query; the refusals are IssueTokenFailedEvent.
	IssueTokenEvent                AuditEventType = "IssueTokenEvent"
	IssueTokenFailedEvent          AuditEventType = "IssueTokenFailedEvent"
	RefreshTokenReuseDetectedEvent AuditEventType = "RefreshTokenReuseDetectedEvent"
	RevokeTokenEvent               AuditEventType = "RevokeTokenEvent"
	RevokeTokenFailedEvent         AuditEventType = "RevokeTokenFailedEvent"
	// IntrospectTokenEvent and UserInfoRequestEvent are the successes of two calls that a resource server makes on every
	// request it gets. They are defined and not published: one event per call would be an access log, and would dwarf every
	// other event. Their refusals are published, as the Failed events.
	IntrospectTokenEvent                 AuditEventType = "IntrospectTokenEvent"
	IntrospectTokenFailedEvent           AuditEventType = "IntrospectTokenFailedEvent"
	UserInfoRequestEvent                 AuditEventType = "UserInfoRequestEvent"
	UserInfoRequestFailedEvent           AuditEventType = "UserInfoRequestFailedEvent"
	DynamicClientRegisteredEvent         AuditEventType = "DynamicClientRegisteredEvent"
	DynamicClientRegistrationFailedEvent AuditEventType = "DynamicClientRegistrationFailedEvent"
)

// Security signals: what an attacker or a broken client causes.
const (
	ClientAuthenticationFailedEvent AuditEventType = "ClientAuthenticationFailedEvent"
	PublicClientWithoutPKCEEvent    AuditEventType = "PublicClientWithoutPKCEEvent"
	PKCEValidationFailedEvent       AuditEventType = "PKCEValidationFailedEvent"
	DPoPProofRejectedEvent          AuditEventType = "DPoPProofRejectedEvent"
	RateLimitExceededEvent          AuditEventType = "RateLimitExceededEvent"
	RedirectURIRejectedEvent        AuditEventType = "RedirectURIRejectedEvent"
	UnknownHostRefusedEvent         AuditEventType = "UnknownHostRefusedEvent"
	CrossSiteRequestRefusedEvent    AuditEventType = "CrossSiteRequestRefusedEvent"
	OversizedRequestRefusedEvent    AuditEventType = "OversizedRequestRefusedEvent"
)

// Keys and cryptography.
const (
	SigningKeyStagedEvent    AuditEventType = "SigningKeyStagedEvent"
	SigningKeyActivatedEvent AuditEventType = "SigningKeyActivatedEvent"
	SigningKeyRetiredEvent   AuditEventType = "SigningKeyRetiredEvent"
	RekeyStartedEvent        AuditEventType = "RekeyStartedEvent"
	RekeyCompletedEvent      AuditEventType = "RekeyCompletedEvent"
	RekeyFailedEvent         AuditEventType = "RekeyFailedEvent"
)

// noisyAuditEvents are the events an attacker can make as often as they like. They are written to the database
// asynchronously and may be dropped under load (the copy in the log is always kept), so that they cannot be used to
// slow the server down or to fill the table. Every other event is written before the caller goes on.
var noisyAuditEvents = map[AuditEventType]struct{}{
	RateLimitExceededEvent:               {},
	ClientAuthenticationFailedEvent:      {},
	SignOnFailedEvent:                    {},
	DPoPProofRejectedEvent:               {},
	PublicClientWithoutPKCEEvent:         {},
	PKCEValidationFailedEvent:            {},
	UnknownHostRefusedEvent:              {},
	CrossSiteRequestRefusedEvent:         {},
	OversizedRequestRefusedEvent:         {},
	RedirectURIRejectedEvent:             {},
	AuthorizationDeniedEvent:             {},
	IssueTokenFailedEvent:                {},
	RevokeTokenFailedEvent:               {},
	IntrospectTokenFailedEvent:           {},
	UserInfoRequestFailedEvent:           {},
	DynamicClientRegistrationFailedEvent: {},
	FederatedSignOnFailedEvent:           {},
	SignUpFailedEvent:                    {},
}

// Noisy reports whether the event is one that an attacker can repeat at will.
func (t AuditEventType) Noisy() bool {
	_, ok := noisyAuditEvents[t]
	return ok
}

// AuditRetentionClass says how long an event is kept: events are stored in partitions per class, and a whole partition is
// dropped when it has expired, so the class of an event is fixed when it is written.
type AuditRetentionClass string

const (
	// AuditRetentionStandard is for everything that matters to an investigation: administration, keys, lockouts, tokens.
	AuditRetentionStandard AuditRetentionClass = "standard"
	// AuditRetentionNoisy is for what an attacker can repeat at will, which is kept for a shorter time.
	AuditRetentionNoisy AuditRetentionClass = "noisy"
)

// AuditRetentionClasses lists every class.
func AuditRetentionClasses() []AuditRetentionClass {
	return []AuditRetentionClass{AuditRetentionStandard, AuditRetentionNoisy}
}

// RetentionClass is the class an event of this type is stored in.
func (t AuditEventType) RetentionClass() AuditRetentionClass {
	if t.Noisy() {
		return AuditRetentionNoisy
	}
	return AuditRetentionStandard
}
