package service

import (
	"context"
	"fmt"
	"log/slog"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// verifiedSubject is what a subject token of a token exchange proved: the provider that vouches for it, its verified claims, and the
// issuer that it named before it was verified (for the event).
type verifiedSubject struct {
	provider  *model.IdentityProvider
	claims    *model.ExternalTokenClaims
	rawIssuer string
}

// verifySubjectToken checks what the subject token of an exchange is and who vouches for it: the profile of the token (RFC 8693
// standard incoming subject token profile constraints [5.7]), the identity provider that its issuer names, and its signature.
func (s *OAuthService) verifySubjectToken(ctx context.Context, tenantID uuid.UUID, subjectToken string, subjectTokenType model.TokenType) (*verifiedSubject, error) {
	// 1. Enforce strict RFC 8693 standard incoming subject token profile constraints [5.7]
	if subjectTokenType != model.TokenTypeIDToken {
		slog.Error("ExchangeExternalToken: unsupported subject token type profile", "type", subjectTokenType)
		return nil, fmt.Errorf("%w: unsupported subject token type profile", port.ErrInvalidGrant)
	}

	// 2. Extract routing parameters unverified securely via our decoupled port helper
	rawIssuer, rawEmail, err := s.crypto.ExtractUnverifiedMetadata(subjectToken)
	if err != nil {
		slog.Error("ExchangeExternalToken: metadata extraction failed", "err", err)
		return nil, fmt.Errorf("%w: metadata extraction failed: %w", port.ErrInvalidGrant, err)
	}

	slog.Debug("ExchangeExternalToken: unverified token claims extracted", "iss", rawIssuer, "email", rawEmail)
	if rawIssuer == "" {
		slog.Error("ExchangeExternalToken: token is missing mandatory issuer identity assertions")
		return nil, fmt.Errorf("%w: token is missing mandatory issuer identity assertions", port.ErrInvalidGrant)
	}

	// 3. Resolve and verify the specific Identity Provider by its explicit issuer string
	activeProvider, err := s.matchIdentityProvider(ctx, tenantID, rawIssuer, rawEmail)
	if err != nil {
		slog.Error("ExchangeExternalToken: external token issuer unrecognized or unmapped", "iss", rawIssuer, "err", err)
		return nil, fmt.Errorf("%w: external token issuer is unrecognized or unmapped for this tenant: %w", port.ErrInvalidGrant, err)
	}

	slog.Debug("ExchangeExternalToken: matched identity provider", "id", activeProvider.ID, "alias", activeProvider.Alias, "partition_id", activeProvider.PartitionID)

	if !activeProvider.Enabled {
		return nil, fmt.Errorf("%w: resolved federated identity provider is administratively deactivated", port.ErrInvalidGrant)
	}

	// 4. Highly optimized unified delegation pass out to our decoupled crypto port perimeter!
	externalClaims, err := s.crypto.ParseAndVerifyExternalToken(ctx, subjectToken, activeProvider.Config.JwksURI, activeProvider.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: cryptographic token signature verification failed: %w", port.ErrInvalidGrant, err)
	}

	// 5. Reference the pure domain values directly from our extracted claims data struct container
	slog.Debug("ExchangeExternalToken: cryptographic signature verified successfully", "sub", externalClaims.Subject, "email", externalClaims.Email, "email_verified", externalClaims.EmailVerified)
	if externalClaims.Subject == "" || externalClaims.Email == "" {
		slog.Error("ExchangeExternalToken: external identity assertions missing mandatory subject or email mapping credentials")
		return nil, fmt.Errorf("%w: external identity assertions missing mandatory credentials", port.ErrInvalidGrant)
	}
	return &verifiedSubject{provider: activeProvider, claims: externalClaims, rawIssuer: rawIssuer}, nil
}
