package service

import (
	"context"
	"fmt"
	"log/slog"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// exchangeClient is the client that asks for the exchange, with the rows that say how it may be used, and the partition of the
// provider that vouches for the subject.
type exchangeClient struct {
	app       *model.Application
	profile   *model.ApplicationProfile
	group     *model.ApplicationGroup
	partition *model.Partition
}

// ExchangeExternalToken executes an RFC 8693 compliant Token Exchange workflow,
// translating external provider assertions into native stateless system token sets [5.7].
func (s *OAuthService) exchangeExternalToken(
	ctx context.Context,
	tenantID uuid.UUID,
	clientID string,
	subjectToken string,
	subjectTokenType model.TokenType,
) (*model.TokenSetResponse, error) {
	slog.Debug("ExchangeExternalToken: starting token exchange", "tenant_id", tenantID, "client_id", clientID, "subject_token_type", subjectTokenType)

	if _, err := ensureTenantActive(ctx, s.storage, tenantID); err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrInvalidGrant, err)
	}

	subject, err := s.verifySubjectToken(ctx, tenantID, subjectToken, subjectTokenType)
	if err != nil {
		return nil, err
	}
	client, err := s.resolveExchangeClient(ctx, tenantID, clientID, subject.provider)
	if err != nil {
		return nil, err
	}
	user, sessionID, err := s.resolveExchangeUser(ctx, tenantID, clientID, subject)
	if err != nil {
		return nil, err
	}

	tenant, err := ensureTenantActive(ctx, s.storage, tenantID)
	if err != nil {
		return nil, fmt.Errorf("oauth_service: failed to resolve tenant boundaries: %w", err)
	}

	return s.mintTokensFromSession(ctx, tenant, mintTokensCommand{
		PartitionAlias:        client.partition.AliasName,
		ClientID:              clientID,
		Subject:               user.ID.String(),
		SessionID:             sessionID,
		Scopes:                exchangeScopes(client.group, tenant),
		IdentityProviderID:    subject.provider.ID,
		IdentityProviderAlias: subject.provider.Alias,
		ACR:                   subject.claims.ACR,
		AMR:                   subject.claims.AMR,
		Confirmation:          nil,
		ExistingTokenFamilyID: "",
		OverrideAudiences:     client.group.AllowedAudiences,
		Application:           client.app,
		ApplicationProfile:    client.profile,
		ApplicationGroup:      client.group,
		Grant:                 model.GrantTypeTokenExchange,
		User:                  user,
		AuditExtra:            map[string]string{"subject_token_type": string(subjectTokenType), "external_issuer": subject.rawIssuer},
	})
}
