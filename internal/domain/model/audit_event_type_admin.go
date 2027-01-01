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
	ApplicationProfileCreatedEvent     AuditEventType = "ApplicationProfileCreatedEvent"
	ApplicationProfileUpdatedEvent     AuditEventType = "ApplicationProfileUpdatedEvent"
	ApplicationProfileDeletedEvent     AuditEventType = "ApplicationProfileDeletedEvent"
	ApplicationGroupCreatedEvent       AuditEventType = "ApplicationGroupCreatedEvent"
	ApplicationGroupUpdatedEvent       AuditEventType = "ApplicationGroupUpdatedEvent"
	ApplicationGroupDeletedEvent       AuditEventType = "ApplicationGroupDeletedEvent"
	IdentityProviderCreatedEvent       AuditEventType = "IdentityProviderCreatedEvent"
	IdentityProviderUpdatedEvent       AuditEventType = "IdentityProviderUpdatedEvent"
	IdentityProviderDeletedEvent       AuditEventType = "IdentityProviderDeletedEvent"
	AdminUserCreatedEvent              AuditEventType = "AdminUserCreatedEvent"
	AdminUserUpdatedEvent              AuditEventType = "AdminUserUpdatedEvent"
	AdminUserBlockedEvent              AuditEventType = "AdminUserBlockedEvent"
	// AdminUserUnblockedEvent is a user who could not sign in and now can: blocked and unblocked, approved, or activated.
	AdminUserUnblockedEvent   AuditEventType = "AdminUserUnblockedEvent"
	AdminUserDeletedEvent     AuditEventType = "AdminUserDeletedEvent"
	AdminPasswordResetEvent   AuditEventType = "AdminPasswordResetEvent"
	AuditLogViewedEvent       AuditEventType = "AuditLogViewedEvent"
	AuditLogExportedEvent     AuditEventType = "AuditLogExportedEvent"
	AuditRetentionPurgedEvent AuditEventType = "AuditRetentionPurgedEvent"
	// AuditPublisherStatsEvent says how many events this node lost since it last said: dropped because the queue to the store was
	// full, refused by the store, or counted under "(other)" by a rollup. It is published only when something was lost, in the trail
	// of the administrative tenant, because the numbers are about the server and not about one tenant.
	AuditPublisherStatsEvent AuditEventType = "AuditPublisherStatsEvent"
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
		ApplicationGroupUpdatedEvent, ApplicationGroupDeletedEvent, ApplicationProfileCreatedEvent, ApplicationProfileUpdatedEvent,
		ApplicationProfileDeletedEvent, IdentityProviderCreatedEvent,
		IdentityProviderUpdatedEvent, IdentityProviderDeletedEvent, AdminUserCreatedEvent, AdminUserUpdatedEvent,
		AdminUserBlockedEvent, AdminUserUnblockedEvent, AdminUserDeletedEvent, AdminPasswordResetEvent, AuditLogViewedEvent,
		AuditLogExportedEvent, AuditRetentionPurgedEvent, AuditPublisherStatsEvent,
	}
}
