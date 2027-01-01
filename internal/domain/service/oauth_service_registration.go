package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// ProcessDynamicRegistration completely encapsulates the RFC 7591 dynamic onboarding pipeline,
// enforcing structural data sanitization, checking software statement signatures, and persisting app configurations.
func (s *OAuthService) ProcessDynamicRegistration(ctx context.Context, tenantID uuid.UUID, payload model.DynamicRegistrationPayload) (*port.DynamicRegistrationResult, error) {
	// 1. Enforce strict sanitization constraints across raw input fragments
	if err := s.SanitizeDynamicRegistrationPayload(&payload); err != nil {
		s.auditRegistrationRefused(ctx, tenantID, err)
		return nil, fmt.Errorf("%w: structural payload sanitation failed: %w", port.ErrInvalidRequest, err)
	}

	// 2. Delegate application provisioning directly down to the existing internal registration machine
	appRecord, plaintextSecret, err := s.RegisterDynamicApplication(ctx, tenantID, payload)
	if err != nil {
		s.auditRegistrationRefused(ctx, tenantID, err)
		return nil, fmt.Errorf("%w: registration request rejected by tenant policies: %w", port.ErrInvalidRequest, err)
	}

	return &port.DynamicRegistrationResult{
		Application:     appRecord,
		PlaintextSecret: plaintextSecret,
	}, nil
}

func (s *OAuthService) SanitizeDynamicRegistrationPayload(payload *model.DynamicRegistrationPayload) error {
	payload.ApplicationName = strings.TrimSpace(payload.ApplicationName)

	if len(payload.ApplicationName) > 128 {
		return fmt.Errorf("%w: registration: application name parameter length limits exceeded", port.ErrDCRPayloadInvalid)
	}

	if strings.ContainsAny(payload.ApplicationName, "<>/\\") {
		return fmt.Errorf("%w: registration: application name contains illegal character scripts", port.ErrDCRPayloadInvalid)
	}

	payload.AllowedScopes = strings.TrimSpace(payload.AllowedScopes)
	if len(payload.AllowedScopes) > 512 {
		return fmt.Errorf("%w: registration: scope descriptor block size limits exceeded", port.ErrDCRPayloadInvalid)
	}
	if payload.AllowedScopes != "" && !strictScopeSyntaxFilter.MatchString(payload.AllowedScopes) {
		return fmt.Errorf("%w: registration: scope string contains illegal characters", port.ErrDCRPayloadInvalid)
	}

	return nil
}

// ValidateSoftwareStatement processes incoming dynamic tokens using a unified, multi-tenant JWKS pipeline.
// Fully purged of all external jwt library couplings, it delegates signature verification
// to the crypto adapter port and runs native business rule audits on the returned domain entity.
func (s *OAuthService) ValidateSoftwareStatement(ctx context.Context, currentTenant *model.Tenant, ssa string) (*model.SoftwareStatementClaims, error) {
	// 1. Delegate cryptographic verification and library type unpacking down to the crypto port adapter ring
	claims, err := s.crypto.DecodeAndVerifySoftwareStatement(ctx, currentTenant, ssa)
	if err != nil {
		return nil, err
	}

	// 2. Execute pure, uncoupled domain business rule validation parameters natively on the detached model entity
	now := s.clock.Now()
	if err := claims.Validate(now); err != nil {
		return nil, fmt.Errorf("%w: software statement business validation exception: %w", port.ErrInvalidRequest, err)
	}

	return claims, nil
}

func (s *OAuthService) RegisterDynamicApplication(
	ctx context.Context,
	tenantID uuid.UUID,
	payload model.DynamicRegistrationPayload,
) (*model.Application, string, error) {
	tenant, err := ensureTenantActive(ctx, s.storage, tenantID)
	if err != nil {
		return nil, "", fmt.Errorf("dynamic_registration: failed to resolve tenant profile context: %w", err)
	}

	if tenant.Config.DCRMode == model.DCRModeOff || tenant.Config.DCRMode == "" {
		return nil, "", fmt.Errorf("%w: dynamic_registration: registration is disabled for this tenant context", port.ErrDCRDisabled)
	}

	var targetSSA string
	var applicationName string

	switch tenant.Config.DCRMode {
	case model.DCRModeSoftwareStatement:
		if payload.SoftwareStatement == "" {
			return nil, "", fmt.Errorf("%w: dynamic_registration: software_statement parameter is mandatory under statement-driven modes", port.ErrDCRStatementRequired)
		}

		claims, err := s.ValidateSoftwareStatement(ctx, tenant, payload.SoftwareStatement)
		if err != nil {
			return nil, "", fmt.Errorf("%w: dynamic_registration: software statement signature validation failed: %w", port.ErrDCRStatementInvalid, err)
		}

		targetSSA = claims.SoftwareID
		applicationName = claims.ClientName
		if applicationName == "" {
			if payload.ApplicationName == "" {
				return nil, "", fmt.Errorf("%w: dynamic_registration: client_name is mandatory under standard onboarding rules", port.ErrDCRClientNameRequired)
			}
			applicationName = payload.ApplicationName
		}

	case model.DCRModePublic, model.DCRModeAuthenticated:
		if payload.ApplicationName == "" {
			return nil, "", fmt.Errorf("%w: dynamic_registration: client_name is mandatory under standard onboarding rules", port.ErrDCRClientNameRequired)
		}
		applicationName = payload.ApplicationName

		if payload.TokenEndpointAuthMethod == "none" || tenant.Config.DCRMode == model.DCRModePublic {
			if tenant.Config.PublicSoftwareStatement == "" {
				return nil, "", fmt.Errorf("%w: dynamic_registration: tenant public software statement anchor is unconfigured", port.ErrDCRAnchorNotConfigured)
			}
			targetSSA = tenant.Config.PublicSoftwareStatement
		} else {
			if tenant.Config.AuthenticatedSoftwareStatement == "" {
				return nil, "", fmt.Errorf("%w: dynamic_registration: tenant authenticated software statement anchor is unconfigured", port.ErrDCRAnchorNotConfigured)
			}
			targetSSA = tenant.Config.AuthenticatedSoftwareStatement
		}

	default:
		return nil, "", fmt.Errorf("%w: dynamic_registration: unsupported tenant deployment mode: %v", port.ErrDCRDisabled, tenant.Config.DCRMode)
	}

	parts := strings.Split(targetSSA, ";")
	if len(parts) != 2 {
		return nil, "", fmt.Errorf("%w: dynamic_registration: malformed software_id format '%s', must match 'profile_name;group_name'", port.ErrDCRTargetUnknown, targetSSA)
	}

	profileLookupName := parts[0]
	groupLookupName := parts[1]

	resolvedProfile, err := s.storage.GetProfileByName(ctx, tenantID, profileLookupName)
	if err != nil {
		return nil, "", fmt.Errorf("%w: dynamic_registration: unrecognized application profile '%s': %w", port.ErrDCRTargetUnknown, profileLookupName, err)
	}

	resolvedGroup, err := s.storage.GetGroupByName(ctx, tenantID, groupLookupName)
	if err != nil {
		return nil, "", fmt.Errorf("%w: dynamic_registration: unrecognized application group '%s': %w", port.ErrDCRTargetUnknown, groupLookupName, err)
	}

	if !resolvedProfile.IsEnabled || !resolvedGroup.IsEnabled {
		return nil, "", fmt.Errorf("%w: dynamic_registration: target profile or group is deactivated", port.ErrDCRTargetDisabled)
	}

	if payload.TokenEndpointAuthMethod == "none" && resolvedProfile.TokenEndpointAuthMethod != "none" {
		return nil, "", fmt.Errorf("%w: dynamic_registration: security breach: public client linked to a confidential application profile", port.ErrDCRPublicOnConfidential)
	}

	if len(payload.RedirectURIs) == 0 {
		payload.RedirectURIs = resolvedGroup.RedirectURIs
	} else {
		for _, reqURI := range payload.RedirectURIs {
			matched := false
			for _, allowedURI := range resolvedGroup.RedirectURIs {
				if reqURI == allowedURI {
					matched = true
					break
				}
			}
			if !matched {
				return nil, "", fmt.Errorf("%w: dynamic_registration: requested redirect_uri %s deviates from group whitelists", port.ErrDCRRedirectNotAllowed, reqURI)
			}
		}
	}

	authMethod := resolvedProfile.TokenEndpointAuthMethod
	var plaintextSecret string
	var hashedSecret *string

	if authMethod != "none" {
		secretBytes := make([]byte, 32)
		_, _ = rand.Read(secretBytes)
		plaintextSecret = base64.RawURLEncoding.EncodeToString(secretBytes)

		hashStr, _ := s.crypto.HashCredential(plaintextSecret)
		hashedSecret = &hashStr
	}

	now := s.clock.Now()
	appRecord := model.Application{
		ID:               uuid.New(),
		TenantID:         tenantID,
		ProfileID:        resolvedProfile.ID,
		GroupID:          resolvedGroup.ID,
		ApplicationName:  applicationName,
		ClientID:         "dyn_" + uuid.NewString(),
		ClientSecretHash: hashedSecret,
		IsEnabled:        true,
		IsDynamic:        true,
		CreatedAt:        now,
		UpdatedAt:        now,
		LastUsedAt:       now,
	}

	if err := s.storage.RegisterApplication(ctx, appRecord); err != nil {
		return nil, "", fmt.Errorf("failed to persist dynamic application entry: %w", err)
	}
	s.auditClientRegistered(ctx, tenant, appRecord, resolvedProfile, resolvedGroup, tenant.Config.DCRMode, len(payload.RedirectURIs))

	return &appRecord, plaintextSecret, nil
}
