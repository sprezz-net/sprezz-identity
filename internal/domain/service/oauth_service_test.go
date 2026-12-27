package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthService_ProcessDiscoveryMetadata_Success(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewOAuthService(storage, nil, nil, nil, clock, nil, nil)

	tenantUUID := uuid.New()
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(&model.Tenant{
		ID:     tenantUUID,
		Name:   "My OAuth Tenant",
		Domain: "identity.my-tenant.com",
		Scheme: "https",
		Config: model.TenantConfig{
			PredefinedScopes: []string{"openid", "profile", "custom-scope"},
			ACRToLevels: map[string]model.Levels{
				"aal2": {AAL: 2},
				"aal1": {AAL: 1},
			},
		},
		IsActive: true,
	}, nil)

	resp, err := svc.ProcessDiscoveryMetadata(context.Background(), tenantUUID, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.Issuer != "https://identity.my-tenant.com" {
		t.Errorf("expected issuer 'https://identity.my-tenant.com', got '%s'", resp.Issuer)
	}

	if len(resp.ScopesSupported) != 3 || resp.ScopesSupported[2] != "custom-scope" {
		t.Errorf("unexpected scopes supported: %v", resp.ScopesSupported)
	}

	if len(resp.ACRValuesSupported) != 2 || resp.ACRValuesSupported[0] != "aal1" || resp.ACRValuesSupported[1] != "aal2" {
		t.Errorf("unexpected sorted ACR values: %v", resp.ACRValuesSupported)
	}
}

// The ID token algorithms the discovery document lists are the ones the server signs with: a relying party that reads the
// document and picks one of them must get a token signed with it.
func TestOAuthService_ProcessDiscoveryMetadata_ListsTheAlgorithmsTheServerSignsWith(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	svc := NewOAuthService(storage, nil, nil, nil, portmock.NewMockClock(time.Now()), nil, nil)
	tenantUUID := uuid.New()
	storage.ResolveTenantByUUIDMock.Return(&model.Tenant{ID: tenantUUID, Domain: "idp.example.com", Scheme: "https", IsActive: true}, nil)

	resp, err := svc.ProcessDiscoveryMetadata(context.Background(), tenantUUID, true)

	require.NoError(t, err)
	assert.Equal(t, model.SignatureAlgorithmNames(model.SupportedSignatureAlgorithms()), resp.IDTokenSigningAlgValuesSupported)
	assert.Contains(t, resp.IDTokenSigningAlgValuesSupported, "EdDSA")
}

func TestOAuthService_ProcessDiscoveryMetadata_TenantNotFound(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewOAuthService(storage, nil, nil, nil, clock, nil, nil)

	tenantUUID := uuid.New()
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(nil, port.ErrTenantNotFound)

	_, err := svc.ProcessDiscoveryMetadata(context.Background(), tenantUUID, true)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestOAuthService_ProcessJWKSetRetrieval(t *testing.T) {
	t.Run("Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(storage, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		tenantUUID := uuid.New()
		storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(&model.Tenant{ID: tenantUUID, IsActive: true}, nil)

		expectedJWKS := []map[string]any{
			{"kty": "RSA", "kid": "key-1"},
		}
		crypto.JWKSForTenantMock.Expect(minimock.AnyContext, "example.com", "https").Return(expectedJWKS, nil)

		res, err := svc.ProcessJWKSetRetrieval(context.Background(), tenantUUID, "example.com", "https")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		keys, ok := res["keys"].([]map[string]any)
		if !ok || len(keys) != 1 || keys[0]["kid"] != "key-1" {
			t.Fatalf("unexpected jwks result: %v", res)
		}
	})

	t.Run("TenantNotFound", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		svc := NewOAuthService(storage, nil, nil, nil, nil, nil, nil)

		tenantUUID := uuid.New()
		storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantUUID).Return(nil, port.ErrTenantNotFound)

		_, err := svc.ProcessJWKSetRetrieval(context.Background(), tenantUUID, "example.com", "https")
		if err == nil {
			t.Fatal("expected error for non-existent tenant")
		}
	})
}

func TestOAuthService_TokenRevocation(t *testing.T) {
	t.Run("ProcessTokenRevocation_MissingToken", func(t *testing.T) {
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		err := svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
			TenantID:    uuid.New(),
			ClientID:    "client-1",
			TokenString: "",
		})
		if err == nil {
			t.Fatal("expected error on empty token")
		}
	})

	t.Run("ProcessTokenRevocation_UnparseableToken_RFC7009Compliance", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		crypto.ExtractUnverifiedRevocationMetadataMock.Expect("corrupted-token").Return("", "", errors.New("unparseable"))

		err := svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
			TenantID:    uuid.New(),
			ClientID:    "client-1",
			TokenString: "corrupted-token",
		})
		if err != nil {
			t.Fatalf("expected nil per RFC 7009 on unparseable token, got %v", err)
		}
	})

	t.Run("ProcessTokenRevocation_ClientMismatch", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		crypto.ExtractUnverifiedRevocationMetadataMock.Expect("valid-token").Return("token-jti", "other-client", nil)

		err := svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
			TenantID:    uuid.New(),
			ClientID:    "client-1",
			TokenString: "valid-token",
		})
		if err == nil {
			t.Fatal("expected error on client mismatch")
		}
	})

	t.Run("ProcessTokenRevocation_Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		crypto := portmock.NewCryptoMock(ctrl)
		now := time.Now().Truncate(time.Second)
		clock := portmock.NewMockClock(now)
		svc := NewOAuthService(storage, nil, nil, nil, clock, nil, nil)
		svc.crypto = crypto

		crypto.ExtractUnverifiedRevocationMetadataMock.Expect("valid-token").Return("token-jti", "client-1", nil)
		storage.RevokeTokenMock.Expect(minimock.AnyContext, "token-jti", now.Add(24*time.Hour)).Return(nil)

		err := svc.ProcessTokenRevocation(context.Background(), port.RevokeTokenCommand{
			TenantID:    uuid.New(),
			ClientID:    "client-1",
			TokenString: "valid-token",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("RevokeTokenDirect", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		crypto := portmock.NewCryptoMock(ctrl)
		now := time.Now().Truncate(time.Second)
		clock := portmock.NewMockClock(now)
		svc := NewOAuthService(storage, nil, nil, nil, clock, nil, nil)
		svc.crypto = crypto

		tenantUUID := uuid.New()
		crypto.ExtractUnverifiedRevocationMetadataMock.Expect("my-token").Return("jti-123", "any-client", nil)
		storage.RevokeTokenMock.Expect(minimock.AnyContext, "jti-123", now.Add(24*time.Hour)).Return(nil)

		err := svc.RevokeToken(context.Background(), tenantUUID, "any-client", "my-token")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestOAuthService_TokenIntrospection(t *testing.T) {
	tenantID := uuid.New()

	t.Run("UnauthenticatedClient", func(t *testing.T) {
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		_, err := svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
			TenantID:              tenantID,
			IsClientAuthenticated: false,
			TargetTokenString:     "some-token",
		})
		if err == nil {
			t.Fatal("expected error when client is unauthenticated")
		}
	})

	t.Run("EmptyToken", func(t *testing.T) {
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		_, err := svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
			TenantID:              tenantID,
			IsClientAuthenticated: true,
			TargetTokenString:     "",
		})
		if err == nil {
			t.Fatal("expected error on empty token")
		}
	})

	t.Run("InvalidSignature_ActiveFalse", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		crypto.VerifyTokenMock.Expect("invalid-token").Return(nil, errors.New("bad sig"))

		resp, err := svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
			TenantID:              tenantID,
			IsClientAuthenticated: true,
			TargetTokenString:     "invalid-token",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Active {
			t.Error("expected active=false for invalid token")
		}
	})

	t.Run("CrossTenantAttempt_ActiveFalse", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(nil, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		otherTenantID := uuid.New()
		crypto.VerifyTokenMock.Expect("cross-tenant-token").Return(map[string]any{
			"tid": otherTenantID.String(),
		}, nil)

		resp, err := svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
			TenantID:              tenantID,
			IsClientAuthenticated: true,
			TargetTokenString:     "cross-tenant-token",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Active {
			t.Error("expected active=false for cross-tenant token")
		}
	})

	t.Run("RevokedToken_ActiveFalse", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(storage, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		crypto.VerifyTokenMock.Expect("revoked-token").Return(map[string]any{
			"tid": tenantID.String(),
			"jti": "revoked-jti",
		}, nil)
		storage.IsTokenRevokedMock.Expect(minimock.AnyContext, "revoked-jti").Return(true, nil)

		resp, err := svc.ProcessTokenIntrospection(context.Background(), port.IntrospectTokenCommand{
			TenantID:              tenantID,
			IsClientAuthenticated: true,
			TargetTokenString:     "revoked-token",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Active {
			t.Error("expected active=false for revoked token")
		}
	})

	t.Run("ValidBearerToken_Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(storage, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		crypto.VerifyTokenMock.Expect("valid-bearer-token").Return(map[string]any{
			"tid":       tenantID.String(),
			"jti":       "valid-jti",
			"sub":       "user-123",
			"client_id": "client-abc",
			"scope":     "openid profile",
			"iss":       "https://tenant.example.com",
			"pid":       "default",
			"exp":       int64(1700000000),
			"iat":       int64(1699999000),
		}, nil)
		storage.IsTokenRevokedMock.Expect(minimock.AnyContext, "valid-jti").Return(false, nil)

		resp, err := svc.IntrospectToken(context.Background(), tenantID, "client-abc", "valid-bearer-token")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !resp.Active {
			t.Error("expected active=true")
		}
		if resp.TokenType != "Bearer" {
			t.Errorf("expected TokenType Bearer, got %s", resp.TokenType)
		}
		if resp.Subject != "user-123" || resp.ClientID != "client-abc" {
			t.Errorf("unexpected subject or client: %v", resp)
		}
	})

	t.Run("ValidDPoPToken_Success", func(t *testing.T) {
		ctrl := minimock.NewController(t)
		storage := portmock.NewStorageMock(ctrl)
		allowTenant(storage)
		crypto := portmock.NewCryptoMock(ctrl)
		svc := NewOAuthService(storage, nil, nil, nil, nil, nil, nil)
		svc.crypto = crypto

		crypto.VerifyTokenMock.Expect("valid-dpop-token").Return(map[string]any{
			"tid": tenantID.String(),
			"jti": "dpop-jti",
			"sub": "user-dpop",
			"azp": "client-dpop",
			"cnf": map[string]any{
				"jkt": "thumbprint-xyz",
			},
		}, nil)
		storage.IsTokenRevokedMock.Expect(minimock.AnyContext, "dpop-jti").Return(false, nil)

		resp, err := svc.IntrospectToken(context.Background(), tenantID, "client-dpop", "valid-dpop-token")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !resp.Active {
			t.Error("expected active=true")
		}
		if resp.TokenType != "DPoP" {
			t.Errorf("expected TokenType DPoP, got %s", resp.TokenType)
		}
		if resp.Confirmation == nil || resp.Confirmation.JKT != "thumbprint-xyz" {
			t.Errorf("unexpected confirmation: %v", resp.Confirmation)
		}
	})
}

// testSession is a live SSO session of a user in the given partition.
func testSession(tenantID uuid.UUID, partitionID int64) *model.SSOSession {
	return &model.SSOSession{ID: uuid.New(), TenantID: tenantID, PartitionID: partitionID, UserProfileID: uuid.New()}
}
