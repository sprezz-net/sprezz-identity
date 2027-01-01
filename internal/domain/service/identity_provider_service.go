package service

import (
	"context"
	"errors"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

type IdentityProviderService struct {
	storage          port.Storage
	adminStorage     port.AdminStorage
	crypto           port.Crypto
	clock            port.Clock
	federationClient port.FederationClient
	event            port.Event
}

func NewIdentityProviderService(storage port.Storage, adminStorage port.AdminStorage, crypto port.Crypto, cl port.Clock, fc port.FederationClient) *IdentityProviderService {
	return &IdentityProviderService{
		storage:          storage,
		adminStorage:     adminStorage,
		crypto:           crypto,
		clock:            cl,
		federationClient: fc,
	}
}

// withStorage is this service working on the storage of a transaction, so what it writes joins that transaction.
func (s *IdentityProviderService) withStorage(storage port.Storage, adminStorage port.AdminStorage) *IdentityProviderService {
	txService := *s
	txService.storage, txService.adminStorage = storage, adminStorage
	return &txService
}

func (s *IdentityProviderService) GetIdentityProviders(ctx context.Context, tenantID uuid.UUID) ([]model.IdentityProvider, error) {
	return s.storage.GetIdentityProviders(ctx, tenantID)
}

func (s *IdentityProviderService) GetPartitionsWithProviders(ctx context.Context, tenantID uuid.UUID) ([]model.PartitionWithProviders, error) {
	return s.storage.GetPartitionsWithProviders(ctx, tenantID)
}

func (s *IdentityProviderService) DiscoverOIDC(ctx context.Context, endpoint string) (*model.OIDCDiscoveryMetadata, error) {
	if endpoint == "" {
		return nil, errors.New("discovery endpoint is required")
	}
	return s.federationClient.FetchOIDCDiscoveryMetadata(ctx, endpoint)
}

func (s *IdentityProviderService) ResolveFederatedLevels(config model.IdentityProviderConfig, externalAcr string, externalAmrs []string) model.ResolvedAssurance {
	// 1. Establish initial system baselines from Identity Provider Defaults
	resolvedAAL := config.AAL
	if resolvedAAL < 1 {
		resolvedAAL = 1 // Safe minimal structural floor
	}

	resolvedIAL := config.IAL
	if resolvedIAL < 1 {
		resolvedIAL = 1 // Safe minimal structural floor
	}

	// 2. Process multi-dimensional Tuple matches if an external ACR is present
	if externalAcr != "" && config.AcrToTuple != nil {
		if tuple, exists := config.AcrToTuple[externalAcr]; exists {
			// If AAL is mapped (> 0), apply it; if 0 (unmapped), leave it as the IDP default
			if tuple.AAL >= 1 && tuple.AAL <= 3 {
				resolvedAAL = tuple.AAL
			}
			// If IAL is mapped (> 0), apply it; if 0 (unmapped), leave it as the IDP default
			if tuple.IAL >= 1 && tuple.IAL <= 3 {
				resolvedIAL = tuple.IAL
			}
		}
	}

	// 3. Process traditional AMR adjustments against AAL if mapped
	if config.AmrToAAL != nil {
		highestAMRMapped := 0
		for _, amr := range externalAmrs {
			cleanAmr := strings.ToLower(strings.TrimSpace(amr))
			if level, exists := config.AmrToAAL[cleanAmr]; exists && level > highestAMRMapped {
				highestAMRMapped = level
			}
		}
		// AMR map values override if they exceed baseline thresholds
		if highestAMRMapped >= 1 && highestAMRMapped <= 3 {
			if highestAMRMapped > resolvedAAL {
				resolvedAAL = highestAMRMapped
			}
		}
	}

	return model.ResolvedAssurance{
		AAL: resolvedAAL,
		IAL: resolvedIAL,
	}
}

func (s *IdentityProviderService) NormalizeFederatedAmr(reachedAAL int) string {
	switch reachedAAL {
	case 2:
		return "federated mfa"
	case 3, 4:
		return "federated hwk"
	default:
		return "federated"
	}
}

type SprezzAssuranceClaims struct {
	AMR []string `json:"amr"`
	ACR string   `json:"acr"`
}

// NormalizeFederatedClaims translates upstream factors and configuration parameters into Sprezz token standards
func NormalizeFederatedClaims(upstreamAMR []string, upstreamACR string, defaultAAL int, acrToTupleMap map[string]model.AcrTuple, amrToAalMap map[string]int) SprezzAssuranceClaims {
	// 1. Establish initial baseline AAL fallback
	resolvedAAL := defaultAAL
	if resolvedAAL < 1 {
		resolvedAAL = 1 // Safe absolute lower boundary
	}

	// Lowercase upstream AMR strings for O(1) map matching checks
	amrMap := make(map[string]bool)
	for _, val := range upstreamAMR {
		amrMap[strings.ToLower(strings.TrimSpace(val))] = true
	}

	// 2. Step A: Check administrative ACR Tuple Matrix first (highest priority)
	if upstreamACR != "" && acrToTupleMap != nil {
		if tuple, exists := acrToTupleMap[upstreamACR]; exists && tuple.AAL > 0 {
			resolvedAAL = tuple.AAL
		}
	}

	// 3. Step B: Evaluate via custom/standard administrative AMR maps
	if amrToAalMap != nil {
		highestAMRMapped := 0
		for factor := range amrMap {
			if level, exists := amrToAalMap[factor]; exists && level > highestAMRMapped {
				highestAMRMapped = level
			}
		}
		if highestAMRMapped > 0 {
			resolvedAAL = highestAMRMapped
		}
	}

	// 4. Step C: Hardcoded Spec Fallback (RFC 8176) if no explicit custom admin map hit
	hasAcrMapping := false
	if upstreamACR != "" && acrToTupleMap != nil {
		if tuple, exists := acrToTupleMap[upstreamACR]; exists && tuple.AAL > 0 {
			hasAcrMapping = true
		}
	}

	if !hasAcrMapping && len(amrToAalMap) == 0 {
		// Evaluate strict Level 3 Hardware isolation
		if amrMap["hwk"] || amrMap["fido"] || amrMap["userpresence"] || amrMap["sc"] {
			resolvedAAL = 3
		} else if amrMap["mfa"] || amrMap["otp"] || amrMap["sms"] || amrMap["pin"] ||
			amrMap["face"] || amrMap["fpt"] || amrMap["swk"] || amrMap["pop"] || amrMap["user"] {
			// Standard Multi-factor / Cryptographic software context
			resolvedAAL = 2
		}
	}

	// 5. Compile Outbound Token Claims Structure
	var outboundAMR []string
	var outboundACR string

	switch resolvedAAL {
	case 3:
		outboundAMR = []string{"federated", "hwk"}
		outboundACR = "urn:sprezz:assurance:aal3"
	case 2:
		outboundAMR = []string{"federated", "mfa"}
		outboundACR = "urn:sprezz:assurance:aal2"
	default:
		outboundAMR = []string{"federated"}
		outboundACR = "urn:sprezz:assurance:aal1"
	}

	return SprezzAssuranceClaims{
		AMR: outboundAMR,
		ACR: outboundACR,
	}
}
