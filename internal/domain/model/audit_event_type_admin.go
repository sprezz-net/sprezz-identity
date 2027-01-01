package model

// Actions in the administration console that the core events do not cover. Signing on to the console is a SignOnEvent:
// the console signs in through this server like any other client.
const (
	TenantCreatedEvent                 AuditEventType = "TenantCreatedEvent"
	TenantUpdatedEvent                 AuditEventType = "TenantUpdatedEvent"
	TenantDeletedEvent                 AuditEventType = "TenantDeletedEvent"
	TenantDomainChangedEvent           AuditEventType = "TenantDomainChangedEvent"
	TenantActivatedEvent               AuditEventType = "TenantActivatedEvent"
	TenantDeactivatedEvent             AuditEventType = "TenantDeactivatedEvent"
	TenantAssuranceMappingChangedEvent AuditEventType = "TenantAssuranceMappingChangedEvent"
	ApplicationCreatedEvent            AuditEventType = "ApplicationCreatedEvent"
	ApplicationUpdatedEvent            AuditEventType = "ApplicationUpdatedEvent"
	ApplicationDeletedEvent            AuditEventType = "ApplicationDeletedEvent"
	ApplicationSecretRotatedEvent      AuditEventType = "ApplicationSecretRotatedEvent"
	ApplicationGroupCreatedEvent       AuditEventType = "ApplicationGroupCreatedEvent"
	ApplicationGroupUpdatedEvent       AuditEventType = "ApplicationGroupUpdatedEvent"
	ApplicationGroupDeletedEvent       AuditEventType = "ApplicationGroupDeletedEvent"
	IdentityProviderCreatedEvent       AuditEventType = "IdentityProviderCreatedEvent"
	IdentityProviderUpdatedEvent       AuditEventType = "IdentityProviderUpdatedEvent"
	IdentityProviderDeletedEvent       AuditEventType = "IdentityProviderDeletedEvent"
	AdminUserCreatedEvent              AuditEventType = "AdminUserCreatedEvent"
	AdminUserUpdatedEvent              AuditEventType = "AdminUserUpdatedEvent"
	AdminUserBlockedEvent              AuditEventType = "AdminUserBlockedEvent"
	AdminUserDeletedEvent              AuditEventType = "AdminUserDeletedEvent"
	AdminPasswordResetEvent            AuditEventType = "AdminPasswordResetEvent"
	AuditLogViewedEvent                AuditEventType = "AuditLogViewedEvent"
	AuditLogExportedEvent              AuditEventType = "AuditLogExportedEvent"
	AuditRetentionPurgedEvent          AuditEventType = "AuditRetentionPurgedEvent"
)

// AllAuditEventTypes is the registry of every event type. A test holds it to the rule that every name ends in Event and
// that no name is used twice.
func AllAuditEventTypes() []AuditEventType {
	return []AuditEventType{
		SignOnEvent, SignOnFailedEvent, AccountLockedEvent, AccountUnlockedEvent, SignOffEvent, SessionExpiredEvent,
		SessionRevokedEvent, FederatedSignOnEvent, FederatedSignOnFailedEvent, SignUpEvent, SignUpFailedEvent,
		StepUpAuthenticationEvent, BackChannelLogoutSentEvent, FrontChannelLogoutEvent, PasswordResetRequestedEvent,
		ChangePasswordEvent, ChangeProfileAttributeEvent, ChangeEmailEvent, VerifyEmailEvent, LinkIdentityEvent,
		UnlinkIdentityEvent, UserBlockedEvent, UserUnblockedEvent, UserDeletedEvent, ConsentGrantedEvent,
		ConsentRevokedEvent, RequestAuthorizationCodeEvent, AuthorizationDeniedEvent, PushedAuthorizationRequestEvent,
		IssueTokenEvent, IssueTokenFailedEvent, RefreshTokenReuseDetectedEvent, RevokeTokenEvent, RevokeTokenFailedEvent,
		IntrospectTokenCalledEvent, IntrospectTokenRollupEvent, IntrospectTokenFailedEvent, UserInfoRequestCalledEvent,
		UserInfoRequestRollupEvent, UserInfoRequestFailedEvent,
		DynamicClientRegisteredEvent, DynamicClientRegistrationFailedEvent, ClientAuthenticationFailedEvent, PublicClientWithoutPKCEEvent,
		PKCEValidationFailedEvent, DPoPProofRejectedEvent, RateLimitExceededEvent, RedirectURIRejectedEvent,
		UnknownHostRefusedEvent, CrossSiteRequestRefusedEvent, OversizedRequestRefusedEvent, SigningKeyStagedEvent,
		SigningKeyActivatedEvent, SigningKeyRetiredEvent, RekeyStartedEvent, RekeyCompletedEvent, RekeyFailedEvent,
		TenantCreatedEvent, TenantUpdatedEvent, TenantDeletedEvent, TenantDomainChangedEvent, TenantActivatedEvent,
		TenantDeactivatedEvent, TenantAssuranceMappingChangedEvent, ApplicationCreatedEvent, ApplicationUpdatedEvent,
		ApplicationDeletedEvent, ApplicationSecretRotatedEvent, ApplicationGroupCreatedEvent,
		ApplicationGroupUpdatedEvent, ApplicationGroupDeletedEvent, IdentityProviderCreatedEvent,
		IdentityProviderUpdatedEvent, IdentityProviderDeletedEvent, AdminUserCreatedEvent, AdminUserUpdatedEvent,
		AdminUserBlockedEvent, AdminUserDeletedEvent, AdminPasswordResetEvent, AuditLogViewedEvent,
		AuditLogExportedEvent, AuditRetentionPurgedEvent,
	}
}
