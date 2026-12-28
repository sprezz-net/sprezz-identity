package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Dynamic client registration (RFC 7591): what a tenant lets a stranger register is decided by the mode of the tenant and
// by the profile and the group that the software statement (or the anchor of the tenant) names. The storage is the real
// one; the only stand-ins are the password hash and the check of the signature of the software statement.

type dcrWorld struct {
	storage *memory.Storage
	svc     *OAuthService
	tenant  model.Tenant
	// statement is what the check of the signature of a software statement reports.
	statement    *model.SoftwareStatementClaims
	statementErr error
	confidential model.ApplicationProfile
	public       model.ApplicationProfile
	group        model.ApplicationGroup
}

const (
	dcrConfidentialAnchor = "confidential-profile;web-group"
	dcrPublicAnchor       = "public-profile;web-group"
)

func newDCRWorld(t *testing.T, mode model.DCRMode) *dcrWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	ctx := context.Background()
	w := &dcrWorld{storage: memory.NewStorage("production")}
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))

	crypto := portmock.NewCryptoMock(ctrl)
	crypto.HashCredentialMock.Optional().Set(func(plain string) (string, error) { return "hash:" + plain, nil })
	crypto.DecodeAndVerifySoftwareStatementMock.Optional().Set(func(context.Context, *model.Tenant, string) (*model.SoftwareStatementClaims, error) {
		return w.statement, w.statementErr
	})
	w.svc = NewOAuthService(w.storage, crypto, nil, nil, clock, nil, nil)

	w.tenant = model.Tenant{ID: uuid.New(), Name: "Acme", Domain: "acme.example.com", IsActive: true, Config: model.TenantConfig{
		DCRMode: mode, PublicSoftwareStatement: dcrPublicAnchor, AuthenticatedSoftwareStatement: dcrConfidentialAnchor,
	}}
	require.NoError(t, w.storage.CreateTenant(ctx, w.tenant))

	w.confidential = model.ApplicationProfile{ID: uuid.New(), TenantID: w.tenant.ID, ProfileName: "confidential-profile", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodClientSecretBasic}
	w.public = model.ApplicationProfile{ID: uuid.New(), TenantID: w.tenant.ID, ProfileName: "public-profile", IsEnabled: true, TokenEndpointAuthMethod: model.AuthMethodNone}
	w.group = model.ApplicationGroup{ID: uuid.New(), TenantID: w.tenant.ID, GroupName: "web-group", IsEnabled: true, RedirectURIs: []string{"https://app.example.com/cb", "https://app.example.com/cb2"}}
	require.NoError(t, w.storage.CreateApplicationProfile(ctx, w.tenant.ID, w.confidential))
	require.NoError(t, w.storage.CreateApplicationProfile(ctx, w.tenant.ID, w.public))
	require.NoError(t, w.storage.CreateApplicationGroup(ctx, w.tenant.ID, w.group))
	return w
}

func (w *dcrWorld) register(payload model.DynamicRegistrationPayload) (*model.Application, string, error) {
	return w.svc.RegisterDynamicApplication(context.Background(), w.tenant.ID, payload)
}

func (w *dcrWorld) setConfig(t *testing.T, change func(*model.TenantConfig)) {
	t.Helper()
	change(&w.tenant.Config)
	require.NoError(t, w.storage.CreateTenant(context.Background(), w.tenant))
}

func (w *dcrWorld) setProfile(t *testing.T, change func(*model.ApplicationProfile)) {
	t.Helper()
	p := w.confidential
	change(&p)
	require.NoError(t, w.storage.UpdateApplicationProfile(context.Background(), w.tenant.ID, p))
}

func (w *dcrWorld) setGroup(t *testing.T, change func(*model.ApplicationGroup)) {
	t.Helper()
	g := w.group
	change(&g)
	require.NoError(t, w.storage.UpdateApplicationGroup(context.Background(), w.tenant.ID, g))
}

func (w *dcrWorld) signedStatement(softwareID, clientName string) {
	w.statement = &model.SoftwareStatementClaims{Issuer: "https://issuer.example", IssuedAt: 1, SoftwareID: softwareID, ClientName: clientName}
}

func (w *dcrWorld) dynamicClients(t *testing.T) []model.ApplicationSummary {
	t.Helper()
	all, err := w.storage.GetDynamicApplicationsSummary(context.Background(), w.tenant.ID)
	require.NoError(t, err)
	return all
}

func TestDynamicRegistration_ATenantThatDoesNotOfferItRefusesEveryone(t *testing.T) {
	cases := map[model.DCRMode]string{
		model.DCRModeOff: "registration is disabled for this tenant",
		"":               "registration is disabled for this tenant",
		"something-else": "unsupported tenant deployment mode",
	}
	for mode, message := range cases {
		w := newDCRWorld(t, mode)

		app, secret, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "App"})

		assert.ErrorContains(t, err, message, "mode %q", mode)
		assert.Nil(t, app)
		assert.Empty(t, secret)
		assert.Empty(t, w.dynamicClients(t), "mode %q registers nothing", mode)
	}
}

func TestDynamicRegistration_AnInactiveTenantRefuses(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)
	w.tenant.IsActive = false
	require.NoError(t, w.storage.CreateTenant(context.Background(), w.tenant))

	_, _, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "App"})

	assert.ErrorIs(t, err, port.ErrTenantInactive)
}

func TestDynamicRegistration_PublicModeRegistersAConfidentialClientWithASecretShownOnce(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)
	w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = dcrConfidentialAnchor })

	app, secret, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "Billing"})

	require.NoError(t, err)
	assert.NotEmpty(t, secret)
	require.NotNil(t, app.ClientSecretHash)
	assert.Equal(t, "hash:"+secret, *app.ClientSecretHash, "only the hash is kept")
	assert.True(t, strings.HasPrefix(app.ClientID, "dyn_"))
	assert.True(t, app.IsDynamic)
	assert.True(t, app.IsEnabled)
	assert.Equal(t, "Billing", app.ApplicationName)
	assert.Equal(t, w.confidential.ID, app.ProfileID)
	assert.Equal(t, w.group.ID, app.GroupID)
	assert.Equal(t, w.tenant.ID, app.TenantID)

	stored, _, _, err := w.storage.GetApplicationByClientID(context.Background(), w.tenant.ID, app.ClientID)
	require.NoError(t, err)
	assert.Equal(t, app.ID, stored.ID)
	assert.Equal(t, *app.ClientSecretHash, *stored.ClientSecretHash)
}

func TestDynamicRegistration_APublicClientGetsNoSecret(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)

	app, secret, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "SPA", TokenEndpointAuthMethod: model.AuthMethodNone})

	require.NoError(t, err)
	assert.Empty(t, secret)
	assert.Nil(t, app.ClientSecretHash)
}

func TestDynamicRegistration_APublicClientCannotBeLinkedToAConfidentialProfile(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)
	w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = dcrConfidentialAnchor })

	_, _, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "SPA", TokenEndpointAuthMethod: model.AuthMethodNone})

	assert.ErrorContains(t, err, "public client linked to a confidential application profile")
}

func TestDynamicRegistration_AuthenticatedModeChoosesTheAnchorByTheKindOfClient(t *testing.T) {
	w := newDCRWorld(t, model.DCRModeAuthenticated)

	confidential, secret, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "Server", TokenEndpointAuthMethod: model.AuthMethodClientSecretBasic})
	require.NoError(t, err)
	public, publicSecret, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "Browser", TokenEndpointAuthMethod: model.AuthMethodNone})
	require.NoError(t, err)

	assert.Equal(t, w.confidential.ID, confidential.ProfileID, "a client with a secret takes the authenticated anchor")
	assert.NotEmpty(t, secret)
	assert.Equal(t, w.public.ID, public.ProfileID, "a client without one takes the public anchor")
	assert.Empty(t, publicSecret)
}

func TestDynamicRegistration_AModeWithoutItsAnchorRefuses(t *testing.T) {
	cases := []struct {
		name    string
		mode    model.DCRMode
		method  model.TokenEndpointAuthMethod
		change  func(*model.TenantConfig)
		message string
	}{
		{"public mode", model.DCRModePublic, "", func(c *model.TenantConfig) { c.PublicSoftwareStatement = "" }, "public software statement anchor is unconfigured"},
		{"authenticated mode, public client", model.DCRModeAuthenticated, model.AuthMethodNone, func(c *model.TenantConfig) { c.PublicSoftwareStatement = "" }, "public software statement anchor is unconfigured"},
		{"authenticated mode, confidential client", model.DCRModeAuthenticated, model.AuthMethodClientSecretPost, func(c *model.TenantConfig) { c.AuthenticatedSoftwareStatement = "" }, "authenticated software statement anchor is unconfigured"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newDCRWorld(t, tc.mode)
			w.setConfig(t, tc.change)

			_, _, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "App", TokenEndpointAuthMethod: tc.method})

			assert.ErrorContains(t, err, tc.message)
		})
	}
}

func TestDynamicRegistration_ANameIsRequiredWhereTheStatementDoesNotBringOne(t *testing.T) {
	for _, mode := range []model.DCRMode{model.DCRModePublic, model.DCRModeAuthenticated} {
		w := newDCRWorld(t, mode)

		_, _, err := w.register(model.DynamicRegistrationPayload{})

		assert.ErrorContains(t, err, "client_name is mandatory", "mode %s", mode)
	}
}

func TestDynamicRegistration_TheAnchorMustNameAProfileAndAGroupThatExistAndAreEnabled(t *testing.T) {
	anchor := func(a string) func(*testing.T, *dcrWorld) {
		return func(t *testing.T, w *dcrWorld) {
			w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = a })
		}
	}
	cases := []struct {
		name    string
		prepare func(*testing.T, *dcrWorld)
		message string
	}{
		{"one part only", anchor("confidential-profile"), "malformed software_id format"},
		{"three parts", anchor("a;b;c"), "malformed software_id format"},
		{"unknown profile", anchor("nope;web-group"), "unrecognized application profile 'nope'"},
		{"unknown group", anchor("confidential-profile;nope"), "unrecognized application group 'nope'"},
		{"disabled profile", func(t *testing.T, w *dcrWorld) {
			anchor(dcrConfidentialAnchor)(t, w)
			w.setProfile(t, func(p *model.ApplicationProfile) { p.IsEnabled = false })
		}, "profile or group is deactivated"},
		{"disabled group", func(t *testing.T, w *dcrWorld) {
			anchor(dcrConfidentialAnchor)(t, w)
			w.setGroup(t, func(g *model.ApplicationGroup) { g.IsEnabled = false })
		}, "profile or group is deactivated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newDCRWorld(t, model.DCRModePublic)
			tc.prepare(t, w)

			app, _, err := w.register(model.DynamicRegistrationPayload{ApplicationName: "App"})

			assert.ErrorContains(t, err, tc.message)
			assert.Nil(t, app)
			assert.Empty(t, w.dynamicClients(t), "a refused registration leaves no client behind")
		})
	}
}

func TestDynamicRegistration_RedirectURIsMustBeAmongThoseOfTheGroup(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)

	_, _, subset := w.register(model.DynamicRegistrationPayload{ApplicationName: "A", RedirectURIs: []string{"https://app.example.com/cb2"}})
	_, _, none := w.register(model.DynamicRegistrationPayload{ApplicationName: "B"})
	_, _, stranger := w.register(model.DynamicRegistrationPayload{ApplicationName: "C", RedirectURIs: []string{"https://app.example.com/cb", "https://evil.example.org/cb"}})
	_, _, prefix := w.register(model.DynamicRegistrationPayload{ApplicationName: "D", RedirectURIs: []string{"https://app.example.com/cb/extra"}})

	assert.NoError(t, subset)
	assert.NoError(t, none, "no URI asked for: the ones of the group apply")
	assert.ErrorContains(t, stranger, "deviates from group whitelists")
	assert.ErrorContains(t, prefix, "deviates from group whitelists", "the match is exact")
}

func TestDynamicRegistration_SoftwareStatementModeTakesTheProfileAndGroupFromTheStatement(t *testing.T) {
	w := newDCRWorld(t, model.DCRModeSoftwareStatement)
	w.signedStatement(dcrConfidentialAnchor, "Name from the statement")

	app, secret, err := w.register(model.DynamicRegistrationPayload{SoftwareStatement: "signed", ApplicationName: "Name from the request"})

	require.NoError(t, err)
	assert.Equal(t, "Name from the statement", app.ApplicationName, "the signed name wins")
	assert.Equal(t, w.confidential.ID, app.ProfileID)
	assert.NotEmpty(t, secret)
}

func TestDynamicRegistration_SoftwareStatementModeFallsBackToTheRequestedName(t *testing.T) {
	w := newDCRWorld(t, model.DCRModeSoftwareStatement)
	w.signedStatement(dcrPublicAnchor, "")

	named, _, err := w.register(model.DynamicRegistrationPayload{SoftwareStatement: "signed", ApplicationName: "From the request"})
	require.NoError(t, err)
	_, _, unnamed := w.register(model.DynamicRegistrationPayload{SoftwareStatement: "signed"})

	assert.Equal(t, "From the request", named.ApplicationName)
	assert.ErrorContains(t, unnamed, "client_name is mandatory")
}

func TestDynamicRegistration_SoftwareStatementModeRefusesWhatCannotBeTrusted(t *testing.T) {
	w := newDCRWorld(t, model.DCRModeSoftwareStatement)

	_, _, missing := w.register(model.DynamicRegistrationPayload{ApplicationName: "App"})

	w.statementErr = errors.New("signature does not verify")
	_, _, forged := w.register(model.DynamicRegistrationPayload{SoftwareStatement: "forged", ApplicationName: "App"})

	w.statementErr = nil
	w.statement = &model.SoftwareStatementClaims{Issuer: "https://issuer.example", IssuedAt: 1, SoftwareID: " "}
	_, _, noSoftwareID := w.register(model.DynamicRegistrationPayload{SoftwareStatement: "signed", ApplicationName: "App"})

	w.signedStatement("not-an-anchor", "App")
	_, _, badAnchor := w.register(model.DynamicRegistrationPayload{SoftwareStatement: "signed"})

	assert.ErrorContains(t, missing, "software_statement parameter is mandatory")
	assert.ErrorContains(t, forged, "signature does not verify")
	assert.ErrorIs(t, noSoftwareID, port.ErrInvalidRequest)
	assert.ErrorContains(t, badAnchor, "malformed software_id format")
	assert.Empty(t, w.dynamicClients(t))
}

func TestValidateSoftwareStatement_ReportsTheSignatureCheckAndTheBusinessRules(t *testing.T) {
	w := newDCRWorld(t, model.DCRModeSoftwareStatement)
	ctx := context.Background()

	w.signedStatement("a;b", "App")
	claims, err := w.svc.ValidateSoftwareStatement(ctx, &w.tenant, "signed")
	require.NoError(t, err)
	assert.Equal(t, "a;b", claims.SoftwareID)

	w.statementErr = errors.New("signature does not verify")
	_, err = w.svc.ValidateSoftwareStatement(ctx, &w.tenant, "forged")
	assert.EqualError(t, err, "signature does not verify")

	w.statementErr = nil
	w.statement = &model.SoftwareStatementClaims{Issuer: "https://issuer.example", IssuedAt: 1}
	_, err = w.svc.ValidateSoftwareStatement(ctx, &w.tenant, "signed")
	assert.ErrorIs(t, err, port.ErrInvalidRequest, "a statement without a software id is a bad request, not a server fault")
}

func TestProcessDynamicRegistration_ReturnsTheClientAndTheSecret(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)
	w.setConfig(t, func(c *model.TenantConfig) { c.PublicSoftwareStatement = dcrConfidentialAnchor })

	result, err := w.svc.ProcessDynamicRegistration(context.Background(), w.tenant.ID, model.DynamicRegistrationPayload{ApplicationName: "  Billing  ", AllowedScopes: " openid profile "})

	require.NoError(t, err)
	assert.Equal(t, "Billing", result.Application.ApplicationName, "the name is trimmed before it is stored")
	assert.NotEmpty(t, result.PlaintextSecret)
}

func TestProcessDynamicRegistration_EveryRefusalIsABadRequest(t *testing.T) {
	w := newDCRWorld(t, model.DCRModePublic)

	_, badInput := w.svc.ProcessDynamicRegistration(context.Background(), w.tenant.ID, model.DynamicRegistrationPayload{ApplicationName: "<script>"})
	_, policy := w.svc.ProcessDynamicRegistration(context.Background(), w.tenant.ID, model.DynamicRegistrationPayload{ApplicationName: "App", RedirectURIs: []string{"https://evil.example.org/cb"}})

	assert.ErrorIs(t, badInput, port.ErrInvalidRequest)
	assert.ErrorIs(t, policy, port.ErrInvalidRequest, "a refusal by the policy of the tenant answers 400, not 500")
}

func TestSanitizeDynamicRegistrationPayload_TrimsAndRefusesWhatIsUnsafe(t *testing.T) {
	svc := &OAuthService{}
	cases := []struct {
		name    string
		payload model.DynamicRegistrationPayload
		message string
	}{
		{"name over 128 bytes", model.DynamicRegistrationPayload{ApplicationName: strings.Repeat("a", 129)}, "length limits exceeded"},
		{"name with <", model.DynamicRegistrationPayload{ApplicationName: "a<b"}, "illegal character"},
		{"name with >", model.DynamicRegistrationPayload{ApplicationName: "a>b"}, "illegal character"},
		{"name with /", model.DynamicRegistrationPayload{ApplicationName: "a/b"}, "illegal character"},
		{"name with a backslash", model.DynamicRegistrationPayload{ApplicationName: `a\b`}, "illegal character"},
		{"scope block over 512 bytes", model.DynamicRegistrationPayload{AllowedScopes: strings.Repeat("a", 513)}, "size limits exceeded"},
		{"scope with a quote", model.DynamicRegistrationPayload{AllowedScopes: `openid "admin"`}, "illegal characters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := tc.payload

			assert.ErrorContains(t, svc.SanitizeDynamicRegistrationPayload(&payload), tc.message)
		})
	}

	ok := model.DynamicRegistrationPayload{ApplicationName: " " + strings.Repeat("a", 128) + " ", AllowedScopes: " " + strings.Repeat("b", 512) + " "}
	require.NoError(t, svc.SanitizeDynamicRegistrationPayload(&ok), "128 and 512 bytes are inside the limits")
	assert.Equal(t, strings.Repeat("a", 128), ok.ApplicationName)
	assert.Equal(t, strings.Repeat("b", 512), ok.AllowedScopes)

	empty := model.DynamicRegistrationPayload{}
	assert.NoError(t, svc.SanitizeDynamicRegistrationPayload(&empty), "no scopes asked for is fine")
}
