package port

import (
	"context"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// Storage handles high-frequency, low-latency hot-paths for core OAuth/OIDC transactions.
// This interface is optimized for targeted lookups and is heavily cached at runtime.
type Storage interface {
	// Centralized atomic transaction port contract signature
	InTransaction(ctx context.Context, fn func(txRepo Storage) error) error

	GetApplicationByClientID(ctx context.Context, tenantUUID uuid.UUID, clientID string) (*model.Application, *model.ApplicationProfile, *model.ApplicationGroup, error)
	RegisterApplication(ctx context.Context, app model.Application) error
	GetProfileByName(ctx context.Context, tenantUUID uuid.UUID, name string) (*model.ApplicationProfile, error)
	GetGroupByName(ctx context.Context, tenantUUID uuid.UUID, name string) (*model.ApplicationGroup, error)

	SaveAuthSession(ctx context.Context, session model.AuthorizationCodeSession) error
	GetAndConsumeAuthSession(ctx context.Context, tenantID uuid.UUID, code string) (*model.AuthorizationCodeSession, error)
	ResolveTenantByDomain(ctx context.Context, domain string) (*model.Tenant, error)
	ResolveTenantByUUID(ctx context.Context, tenantID uuid.UUID) (*model.Tenant, error)

	GetEnabledIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error)
	GetIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error)
	GetIdentityProvidersByUUIDs(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]model.IdentityProvider, error)
	GetIdentityProvidersByTypeAndPartition(ctx context.Context, tenantID uuid.UUID, partitionID int64, idpType string) ([]model.IdentityProvider, error)
	GetIdentityProviderByAlias(ctx context.Context, tenantID uuid.UUID, alias string) (*model.IdentityProvider, error)
	GetIdentityProviderByUUID(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) (*model.IdentityProvider, error)
	// GetPartitionsWithProviders interrogates the database cluster using atomic JSON
	// aggregation blocks to fetch all partitions alongside their pre-grouped identity provider lists.
	GetPartitionsWithProviders(ctx context.Context, tenantID uuid.UUID) ([]model.PartitionWithProviders, error)

	// Refactored User Profile and Identity Storage Methods to enforce strict multi-tenant boundaries
	GetUserProfileByID(ctx context.Context, tenantID uuid.UUID, partitionID int64, id uuid.UUID) (*model.UserProfile, error)
	GetUserProfileByIDAndPartitionAlias(ctx context.Context, tenantID uuid.UUID, partitionAlias string, id uuid.UUID) (*model.UserProfile, error)
	FindProfileByEmail(ctx context.Context, tenantID uuid.UUID, partitionID int64, email string) (*model.UserProfile, error)
	GetUserProfileByPreferredUsername(ctx context.Context, tenantID uuid.UUID, partitionID int64, username string) (*model.UserProfile, error)
	SaveUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error

	// Identity Handling and Security Brute-Force lockout ports

	GetUserIdentitiesByProfileID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, profileID uuid.UUID) ([]model.UserIdentity, error)
	GetUserIdentityByIdentifier(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, identifier string) (*model.UserIdentity, error)
	GetUserIdentityByProviderAndExternalID(ctx context.Context, tenantID uuid.UUID, partitionID int64, providerID uuid.UUID, externalID string) (*model.UserIdentity, error)
	UpsertUserIdentity(ctx context.Context, tenantID uuid.UUID, partitionID int64, identity model.UserIdentity) error
	UpdatePasswordLockoutState(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID, failedCount int, lastAttempt *time.Time, blockedUntil *time.Time) error
	ResetPasswordCounters(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) error
	// TrackUserLogin records a successful sign-in atomically, and links the identity to the profile when it is not linked yet.
	// If the link doesn't exist (first-time coupling), it creates it with a count of 1.
	// If it does exist (subsequent logins), it increments the count (Count++) and updates the timestamp.
	//
	// Linking is a trust decision, so it is made only for a sign-in that has happened: the domain calls it when the session
	// exists (SSOSessionService.PromoteSession), after the account gate, and for a token exchange that has no browser session
	// after the same gate. It must not be called for a sign-in that was refused.
	TrackUserLogin(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID uuid.UUID, providerID uuid.UUID, externalSub string, loginTime time.Time) error

	// Password Credential Verification Gating Methods
	GetPasswordCredentialByProfileID(ctx context.Context, tenantID uuid.UUID, partitionID int64, userProfileID uuid.UUID, providerID uuid.UUID) (*model.PasswordCredential, error)
	SavePasswordCredential(ctx context.Context, credential model.PasswordCredential) error

	// RevokeProviderGrants deletes what a user was granted by signing in through one identity provider: the authorization
	// codes not yet exchanged and the refresh tokens, whole families of them. Sessions that are open and tokens already
	// issued are not touched here.
	RevokeProviderGrants(ctx context.Context, tenantID uuid.UUID, subject string, providerID uuid.UUID) error

	// RevokeIdentityProviderGrants deletes what every user was granted by signing in through one identity provider: the refresh
	// tokens, whole families of them, and the authorization codes not yet exchanged. It is what removing a provider must do, because
	// the tokens name the provider and nothing ties them to its row. Called inside InTransaction it is part of that transaction.
	RevokeIdentityProviderGrants(ctx context.Context, tenantID uuid.UUID, providerID uuid.UUID) error

	// RevokeUserAccess ends everything a user holds that lets them act as themselves: every browser session, every refresh token
	// (the whole family of each) and every authorization code that was not exchanged yet, whatever provider they came through. It is
	// what a blocked, deactivated or deleted user, or one whose password was reset, must lose at once. Access tokens that were already
	// issued stay valid until they expire: they are not stored. Called inside InTransaction it is part of that transaction.
	RevokeUserAccess(ctx context.Context, tenantID uuid.UUID, userProfileID uuid.UUID) error

	// Browser SSO sessions. The token hash is the SHA-256 of the cookie secret; the secret itself is never stored.
	// A session is pending (a sign-in in progress, no user) or active.
	SaveSSOSession(ctx context.Context, session model.SSOSession, tokenHash []byte) error
	// GetLiveSSOSession returns a pending or active session, or ErrSessionNotFound when it does not exist for this
	// tenant or has passed its absolute or idle deadline at "now".
	GetLiveSSOSession(ctx context.Context, tenantID uuid.UUID, tokenHash []byte, now time.Time) (*model.SSOSession, error)
	// PromoteSSOSession makes a pending session active under a new token hash. It returns ErrSessionNotFound unless
	// the session is pending, unexpired and in the partition of the session, so it can only succeed once.
	PromoteSSOSession(ctx context.Context, session model.SSOSession, newTokenHash []byte, now time.Time) error
	// TouchSSOSession moves the idle deadline of an active session.
	TouchSSOSession(ctx context.Context, tenantID uuid.UUID, tokenHash []byte, lastSeenAt time.Time, idleExpiresAt time.Time) error
	DeleteSSOSession(ctx context.Context, tenantID uuid.UUID, sessionID uuid.UUID) error
	DeleteSSOSessionsByUser(ctx context.Context, tenantID uuid.UUID, userProfileID uuid.UUID) error

	SaveInteractionSession(ctx context.Context, session model.InteractionSession) error
	GetAndConsumeInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error)
	GetInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error)
	RevokeToken(ctx context.Context, tokenID string, expiresAt time.Time) error
	IsTokenRevoked(ctx context.Context, tokenID string) (bool, error)

	// RecordClientSessionLink stores an idempotent entry linking an active browser single-sign-on
	// session directly to a client application footprint inside the database backend.
	RecordClientSessionLink(ctx context.Context, tenantID uuid.UUID, sessionID string, clientID string, associatedAt time.Time) error

	// GetApplicationsLogoutContextBySession queries the relational storage using an active session ID
	// to extract only the target application nodes and logout destinations utilized during that specific browser lifecycle.
	GetApplicationsLogoutContextBySession(ctx context.Context, tenantUUID uuid.UUID, sessionID string) ([]model.Application, error)

	// PruneExpiredTokens clears out stale cache partitions across the operational tables, and the links of browser sessions
	// that are gone to their clients. It does not remove browser sessions: SweepExpiredSSOSessions does, and counts them.
	PruneExpiredTokens(ctx context.Context) error

	// SweepExpiredSSOSessions removes the browser sessions past their absolute or idle deadline and says how many signed-in ones
	// ended of each kind for each tenant. Each session is removed, and so counted, by one caller when nodes sweep at once. A
	// pending session (a sign-in that was never finished) is removed and not counted. It is the only thing that removes sessions by
	// time, so none is removed without being counted. The links of the removed sessions to their clients are removed by
	// PruneExpiredTokens, which runs after it.
	SweepExpiredSSOSessions(ctx context.Context) ([]ExpiredSessions, error)

	// SaveOutboundHandshake persists the transient protocol tracking parameters (PKCE/State)
	// for any ongoing inbound or outbound OIDC federation handshake transaction.
	SaveOutboundHandshake(ctx context.Context, session model.OutboundHandshakeSession) error
	// GetAndConsumeOutboundHandshake retrieves a tracking handshake record by its unique
	// state token ID and instantly deletes it from persistence to prevent token replay vectors.
	// The state only redeems when the handshake is bound to one of the given pending session IDs.
	GetAndConsumeOutboundHandshake(ctx context.Context, tenantID uuid.UUID, incomingState string, sessionIDs []uuid.UUID) (*model.OutboundHandshakeSession, error)

	SavePAR(ctx context.Context, req model.PushedAuthorizationRequest) error
	GetAndConsumePAR(ctx context.Context, tenantID uuid.UUID, requestURI string) (*model.PushedAuthorizationRequest, error)
	// ConsumeDPoPProof records the jti of a DPoP proof until expiresAt and reports whether this call did it. Of two
	// requests that present the same proof at the same moment exactly one gets true; the other is a replay. A jti whose
	// time has passed can be recorded again.
	ConsumeDPoPProof(ctx context.Context, jti string, expiresAt time.Time) (bool, error)

	SaveRefreshToken(ctx context.Context, token model.RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenID string) (*model.RefreshToken, error)
	// MarkRefreshTokenUsed marks a refresh token used and reports whether this call did it. Of two requests that present
	// the same token at the same moment exactly one gets true, so only one of them is allowed to mint new tokens, and
	// the other is a replay.
	MarkRefreshTokenUsed(ctx context.Context, tokenID string) (bool, error)
	RevokeRefreshTokenFamily(ctx context.Context, tokenFamilyID string) error
	PurgeTenantSessionsAndTokens(ctx context.Context, tenantID uuid.UUID) error

	GetPartitions(ctx context.Context, tenantID uuid.UUID) ([]model.Partition, error)
	GetPartitionByID(ctx context.Context, tenantID uuid.UUID, partitionID int64) (*model.Partition, error)
	GetPartitionByAlias(ctx context.Context, tenantID uuid.UUID, alias string) (*model.Partition, error)

	// SaveFederatedSession persists or mutates an upstream cryptographic session state securely [5.7]
	SaveFederatedSession(ctx context.Context, session model.FederatedSession) error
	// GetFederatedSessionByLocalSessionID retrieves upstream tokens using our native tracking session reference [7.3]
	GetFederatedSessionByLocalSessionID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, sessionID string) (*model.FederatedSession, error)
	// FindFederatedSessionByUpstreamSubject locates a mapping record for incoming upstream Back-Channel SLO webhooks [7.2]
	FindFederatedSessionByUpstreamSubject(ctx context.Context, tenantUUID uuid.UUID, idpID uuid.UUID, upstreamSub string) (*model.FederatedSession, error)
	// DeleteFederatedSession explicitly purges a single federated mapping layer during single-logouts [7.1]
	DeleteFederatedSession(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, sessionID string) error
	// PruneExpiredFederatedSessions sweeps old, obsolete upstream keys matching background cleaning intervals [6.3]
	PruneExpiredFederatedSessions(ctx context.Context, now time.Time) (int64, error)
}

// AdminStorage handles administrative data-heavy queries and mutations driven by the dashboard panel.
type AdminStorage interface {
	GetDynamicApplicationsSummary(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationSummary, error)
	GetStaticApplicationsSummary(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationSummary, error)

	GetApplicationProfiles(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationProfile, error)
	GetApplicationGroups(ctx context.Context, tenantUUID uuid.UUID) ([]model.ApplicationGroup, error)
	GetApplicationProfileByID(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationProfile, error)
	GetApplicationGroupByID(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) (*model.ApplicationGroup, error)

	CreateApplication(ctx context.Context, tenantUUID uuid.UUID, app model.Application) error
	UpdateApplication(ctx context.Context, tenantUUID uuid.UUID, clientID string, app model.Application) error
	DeleteApplication(ctx context.Context, tenantID uuid.UUID, clientID string) error

	CreateApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error
	UpdateApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, profile model.ApplicationProfile) error

	CreateApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, group model.ApplicationGroup) error
	UpdateApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, group model.ApplicationGroup) error
	DeleteApplicationGroup(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) error
	// DeleteApplicationGroupWithApplications removes a group by name together with every application bound to it, in one
	// transaction and whatever the system flag of the group. A group that does not exist is not an error.
	DeleteApplicationGroupWithApplications(ctx context.Context, tenantUUID uuid.UUID, groupName string) error
	DeleteApplicationProfile(ctx context.Context, tenantUUID uuid.UUID, id uuid.UUID) error
	GetApplicationsByGroup(ctx context.Context, tenantUUID uuid.UUID, groupID uuid.UUID) ([]model.ApplicationSummary, error)
	GetApplicationsByProfile(ctx context.Context, tenantUUID uuid.UUID, profileID uuid.UUID) ([]model.ApplicationSummary, error)

	CreateTenant(ctx context.Context, tenant model.Tenant) error
	GetAllTenants(ctx context.Context) ([]model.Tenant, error)
	DeleteTenant(ctx context.Context, tenantUUID uuid.UUID) error
	// GetAllTenantUsage counts the users, applications, groups, profiles, providers and partitions of every tenant.
	GetAllTenantUsage(ctx context.Context) ([]model.TenantUsage, error)

	CreateIdentityProvider(ctx context.Context, tenantID uuid.UUID, provider model.IdentityProvider) error
	// GetIdentityProviderUsage reports linked users, allowing groups and the last sign-in per provider of a tenant.
	GetIdentityProviderUsage(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProviderUsage, error)
	DeleteIdentityProvider(ctx context.Context, tenantID uuid.UUID, idpID uuid.UUID) error

	GetUserProfilesByTenant(ctx context.Context, tenantID uuid.UUID, partitionID int64) ([]model.UserProfile, error)
	DeleteUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, userID uuid.UUID) error
	UpdateUserProfile(ctx context.Context, tenantID uuid.UUID, partitionID int64, profile model.UserProfile) error
	GetUserIdentities(ctx context.Context, userProfileID uuid.UUID) ([]model.UserIdentity, error)
	DecoupleIdentity(ctx context.Context, userProfileID uuid.UUID, identityProviderID uuid.UUID) error

	CreatePartition(ctx context.Context, tenantID uuid.UUID, name, aliasName string) (*model.Partition, error)
}
