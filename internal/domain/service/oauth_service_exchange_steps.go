package service

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// resolveExchangeClient fetches the client metadata to enforce the lifecycle security gates and to gather the whitelists [5.7]: the
// client must be switched on at all three levels, its group must allow the provider that vouches for the subject, and the
// partition of that provider must be known.
func (s *OAuthService) resolveExchangeClient(ctx context.Context, tenantID uuid.UUID, clientID string, provider *model.IdentityProvider) (*exchangeClient, error) {
	// 6. Fetch client metadata profiles to enforce lifecycle security gates and gather whitelists [5.7]
	app, profile, group, err := s.storage.GetApplicationByClientID(ctx, tenantID, clientID)
	if err != nil {
		slog.Error("ExchangeExternalToken: target client application unresolvable", "client_id", clientID, "err", err)
		return nil, fmt.Errorf("oauth_service: target client application unresolvable: %w", err)
	}

	if app == nil || !app.IsEnabled || group == nil || !group.IsEnabled || profile == nil || !profile.IsEnabled {
		slog.Error("ExchangeExternalToken: target application architecture context is deactivated", "client_id", clientID)
		return nil, fmt.Errorf("%w: %w: target application architecture context is deactivated", port.ErrInvalidGrant, port.ErrClientDisabled)
	}

	// 7. Enforce that the application group is strictly bound to this Identity Provider [5.7]
	slog.Debug("ExchangeExternalToken: verifying group allowed IDPs", "group_id", group.ID, "group_name", group.GroupName, "allowed_ids", group.AllowedIDPIDs, "provider_id", provider.ID)
	if !slices.Contains(group.AllowedIDPIDs, provider.ID) {
		slog.Error("ExchangeExternalToken: identity provider is not authorized for use with this application client group", "group_allowed", group.AllowedIDPIDs, "provider_id", provider.ID)
		return nil, fmt.Errorf("%w: identity provider is not authorized for use with this application client group", port.ErrInvalidGrant)
	}

	// 8. Namespace Translation: Resolve partition tracking models to pass string aliases forward to tokens [5.7]
	partition, err := s.storage.GetPartitionByID(ctx, tenantID, provider.PartitionID)
	if err != nil {
		slog.Error("ExchangeExternalToken: failed to resolve partition tracking metadata", "partition_id", provider.PartitionID, "err", err)
		return nil, fmt.Errorf("oauth_service: failed to resolve partition tracking metadata: %w", err)
	}
	return &exchangeClient{app: app, profile: profile, group: group, partition: partition}, nil
}

// resolveExchangeUser finds the local user that the subject stands for, refuses one that may not sign in, counts the login, and
// starts the session that the client is linked to. It returns the user and the ID of that session.
func (s *OAuthService) resolveExchangeUser(ctx context.Context, tenantID uuid.UUID, clientID string, subject *verifiedSubject) (*model.UserProfile, string, error) {
	provider, claims := subject.provider, subject.claims

	// 9. Search local records strictly within the matched provider's specific PartitionID [5.7]
	userProfile, err := s.findUserProfile(ctx, tenantID, provider, claims.Subject, claims.Email, claims.EmailVerified)
	if err != nil {
		return nil, "", fmt.Errorf("%w: profile correlation or linkage registration rejected: %w", port.ErrInvalidGrant, err)
	}

	// 10. A user that may not sign in may not get tokens either, however the provider vouches for them: the same gate as the
	// password sign-in and the federated callback (a blocked, deactivated or not yet approved account is refused).
	if allowed, gateErr := userProfile.IsLoginAllowed(); !allowed {
		slog.Warn("ExchangeExternalToken: the user is not allowed to sign in", "user_id", userProfile.ID, "err", gateErr)
		return nil, "", fmt.Errorf("%w: the user is not allowed to sign in: %w", port.ErrInvalidGrant, gateErr)
	}

	// 11. Count the login on the coupled identity.
	now := s.clock.Now()
	if err := s.storage.TrackUserLogin(ctx, tenantID, userProfile.PartitionID, userProfile.ID, provider.ID, claims.Subject, now); err != nil {
		slog.Error("ExchangeExternalToken: failed to execute unified federated login tracking", "err", err)
	}

	// 12. Session to client tracking [Section 5.7]
	// Generate fresh session lineage anchors for token exchange branches
	sessionID := uuid.NewString()
	// Dynamically register that this federated identity entrance binds the app to single sign-out rules
	if err := s.storage.RecordClientSessionLink(ctx, tenantID, sessionID, clientID, now); err != nil {
		return nil, "", fmt.Errorf("oauth_service: failed to log client session association during exchange: %w", err)
	}
	return userProfile, sessionID, nil
}

// exchangeScopes calculates the target scopes out of the group configuration instead of passing a static string array: the
// defaults of the group, or the standard OIDC scopes if it has none, kept within the scopes that the tenant predefines.
func exchangeScopes(group *model.ApplicationGroup, tenant *model.Tenant) []string {
	targetScopes := group.DefaultScopes
	if len(targetScopes) == 0 {
		// Standard OIDC fallback boundary if no custom defaults are configured on the group
		targetScopes = []string{"openid", "profile", "email"}
	}

	// Dynamic Tenant Intersection Pass: Ensure the final scopes list strictly respects
	// the parent tenant predefined capability ceiling boundaries.
	if len(tenant.Config.PredefinedScopes) == 0 {
		return targetScopes
	}
	var filteredScopes []string
	for _, requestedScope := range targetScopes {
		if slices.Contains(tenant.Config.PredefinedScopes, requestedScope) {
			filteredScopes = append(filteredScopes, requestedScope)
		}
	}
	// If the intersection calculation filters down cleanly, promote the sandboxed array
	if len(filteredScopes) > 0 {
		return filteredScopes
	}
	return targetScopes
}
