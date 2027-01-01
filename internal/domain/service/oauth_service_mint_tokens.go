package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"time"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
)

// signAccessToken builds the claims of the access token and signs it. It returns the token and its jti.
func (s *OAuthService) signAccessToken(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand, profile *model.ApplicationProfile, audiences []string, now time.Time) (string, string, error) {
	claims := model.TokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			Issuer:                tenant.GetBaseURI(),
			Subject:               cmd.Subject,
			ExpiresAt:             now.Add(profile.AccessTokenLifetime).Unix(),
			IssuedAt:              now.Unix(),
			TokenID:               uuid.New().String(),
			TenantID:              tenant.ID,
			ClientID:              cmd.ClientID,
			SessionID:             cmd.SessionID,
			IdentityProviderID:    cmd.IdentityProviderID,
			IdentityProviderAlias: cmd.IdentityProviderAlias,
			ACR:                   cmd.ACR,
			AMR:                   cmd.AMR,
			Confirmation:          cmd.Confirmation,
		},
		Audiences:      audiences,
		PartitionAlias: cmd.PartitionAlias,
		Scopes:         cmd.Scopes,
	}

	// Cryptographically sign the target access token via the driving ports layer
	signed, err := s.crypto.SignAccessToken(ctx, claims, profile.SigningAlgorithm)
	if err != nil {
		return "", "", fmt.Errorf("oauth_service: access token signature sequence failed: %w", err)
	}
	return signed, claims.TokenID, nil
}

// signIDToken makes the OIDC ID token (OIDCTokenClaims) [5.7]. It is empty when the scopes do not hold openid, or when the
// subject is not a user.
func (s *OAuthService) signIDToken(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand, profile *model.ApplicationProfile, now time.Time) (string, error) {
	if !slices.Contains(cmd.Scopes, "openid") {
		return "", nil
	}
	parsedSubUUID, err := uuid.Parse(cmd.Subject)
	if err != nil {
		return "", nil
	}

	// Pull user details securely scoping via the stateless alias partition filter
	userProfile, _ := s.storage.GetUserProfileByIDAndPartitionAlias(ctx, tenant.ID, cmd.PartitionAlias, parsedSubUUID)

	idTokenClaims := model.OIDCTokenClaims{
		BaseTokenClaims: model.BaseTokenClaims{
			Issuer:                tenant.GetBaseURI(),
			Subject:               cmd.Subject,
			ExpiresAt:             now.Add(profile.IDTokenLifetime).Unix(),
			IssuedAt:              now.Unix(),
			TokenID:               uuid.New().String(),
			TenantID:              tenant.ID,
			ClientID:              cmd.ClientID,
			SessionID:             cmd.SessionID,
			IdentityProviderID:    cmd.IdentityProviderID,
			IdentityProviderAlias: cmd.IdentityProviderAlias,
			ACR:                   cmd.ACR,
			AMR:                   cmd.AMR,
			Confirmation:          cmd.Confirmation,
		},
		Audience: cmd.ClientID, // OIDC tokens are always bound to the clientID as audience
		AuthTime: now.Unix(),   // Binds local baseline token completion anchor
	}

	if userProfile != nil {
		idTokenClaims.Name = userProfile.Name
		idTokenClaims.GivenName = userProfile.FirstName
		idTokenClaims.FamilyName = userProfile.LastName
		idTokenClaims.PreferredUsername = userProfile.PreferredUsername
		idTokenClaims.Email = userProfile.Email
		idTokenClaims.EmailVerified = userProfile.EmailVerified
	}

	signed, err := s.crypto.SignIDToken(ctx, idTokenClaims, cmd.Scopes, profile.SigningAlgorithm)
	if err != nil {
		return "", fmt.Errorf("oauth_service: failed to sign oidc id_token payload: %w", err)
	}
	return signed, nil
}

// issueRefreshToken structures and persists the single-use refresh token to the database registry. It returns the token and the
// family it belongs to: the one the request brought (a rotation), or a new one.
func (s *OAuthService) issueRefreshToken(ctx context.Context, tenant *model.Tenant, cmd mintTokensCommand, audiences []string, expiresAt, now time.Time) (string, string, error) {
	rtBuffer := make([]byte, 32)
	if _, err := rand.Read(rtBuffer); err != nil {
		return "", "", fmt.Errorf("oauth_service: random bytes generation failure: %w", err)
	}
	refreshTokenID := base64.RawURLEncoding.EncodeToString(rtBuffer)

	tokenFamilyID := cmd.ExistingTokenFamilyID
	if tokenFamilyID == "" {
		familyBuffer := make([]byte, 32)
		if _, err := rand.Read(familyBuffer); err == nil {
			tokenFamilyID = base64.RawURLEncoding.EncodeToString(familyBuffer)
		}
	}

	record := model.RefreshToken{
		TokenID:               refreshTokenID,
		TenantID:              tenant.ID,
		ClientID:              cmd.ClientID,
		Subject:               cmd.Subject,
		Scopes:                cmd.Scopes,
		TokenFamilyID:         tokenFamilyID,
		IsUsed:                false,
		ExpiresAt:             expiresAt,
		CreatedAt:             now,
		IdentityProviderID:    cmd.IdentityProviderID,
		IdentityProviderAlias: cmd.IdentityProviderAlias,
		SessionID:             cmd.SessionID,
		// What the next access token is built from, since the refresh request brings nothing but this token.
		PartitionAlias:  cmd.PartitionAlias,
		ACR:             cmd.ACR,
		AMR:             cmd.AMR,
		Audiences:       audiences,
		ConfirmationJKT: confirmationJKT(cmd.Confirmation),
	}
	if err := s.storage.SaveRefreshToken(ctx, record); err != nil {
		return "", "", fmt.Errorf("oauth_service: failed to log token lineage tracking state: %w", err)
	}
	return refreshTokenID, tokenFamilyID, nil
}
