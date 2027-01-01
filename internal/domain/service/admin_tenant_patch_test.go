package service_test

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The old settings handler rebuilt the lists from the form and reused the rest, so what a card did not show had to
// survive by luck. Every section must leave everything outside it exactly as it was.
func TestPatchTenant_EverySectionKeepsWhatItDoesNotShow(t *testing.T) {
	sections := []port.PatchTenantCommand{
		{Section: port.TenantSectionGeneral, Name: "Acme Corp", Domain: "acme.example.com"},
		{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"https://acme.example.com/cb", "https://acme.example.com/cb2"}, DefaultRedirectURI: "https://acme.example.com/cb2"},
		{Section: port.TenantSectionScopes, PredefinedScopes: []string{"openid", "email"}, PredefinedAudiences: []string{}},
	}
	for _, cmd := range sections {
		t.Run(string(cmd.Section), func(t *testing.T) {
			f := newTenantFixture(t)
			f.storage.ResolveTenantByDomainMock.Optional().Return(&f.acme, nil)
			saved := f.captureSave()

			cmd.TenantID, cmd.Actor = f.acme.ID, f.actorOf(f.acme)
			require.NoError(t, f.svc.PatchTenant(context.Background(), cmd))

			assert.Equal(t, 2, saved.Config.DefaultAAL, "assurance level")
			assert.True(t, saved.Config.ACREssential)
			assert.Equal(t, "sealed", saved.Config.EncryptedAdminSecret, "secrets are never dropped")
			assert.Equal(t, map[string]model.Levels{"gold": {AAL: 3}}, saved.Config.ACRToLevels)
			assert.True(t, saved.Config.AllowSignup, "registration mode")
			assert.Equal(t, f.acme.ID, saved.ID)
			assert.False(t, saved.IsSystem)
		})
	}
}

func TestPatchTenant_SectionFieldsLandWhereExpected(t *testing.T) {
	f := newTenantFixture(t)
	f.storage.ResolveTenantByDomainMock.Optional().Return(nil, port.ErrTenantNotFound)
	f.tenants.FollowDomainChangeMock.Optional().Return(nil) // the first section changes the domain
	saved := f.captureSave()

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral, Name: "  Acme Corp ", Domain: " ACME2.Example.com ",
	}))
	assert.Equal(t, "Acme Corp", saved.Name)
	assert.Equal(t, "acme2.example.com", saved.Domain)
	assert.Equal(t, []string{"openid", "profile"}, saved.Config.PredefinedScopes, "other sections are untouched")

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionScopes,
		PredefinedScopes: []string{" openid ", "email", "email"}, PredefinedAudiences: []string{"https://api.example.com"},
	}))
	assert.Equal(t, []string{"openid", "email"}, saved.Config.PredefinedScopes, "trimmed and de-duplicated")
	assert.Equal(t, "Acme", saved.Name, "the name section is untouched")
}

func TestPatchTenant_Validation(t *testing.T) {
	cases := map[string]struct {
		cmd   port.PatchTenantCommand
		field string
	}{
		"empty name":                  {port.PatchTenantCommand{Section: port.TenantSectionGeneral, Domain: "acme.example.com"}, "name"},
		"domain with a scheme":        {port.PatchTenantCommand{Section: port.TenantSectionGeneral, Name: "A", Domain: "https://acme.example.com"}, "domain"},
		"scopes without openid":       {port.PatchTenantCommand{Section: port.TenantSectionScopes, PredefinedScopes: []string{"email"}}, "predefined_scopes"},
		"relative audience":           {port.PatchTenantCommand{Section: port.TenantSectionScopes, PredefinedScopes: []string{"openid"}, PredefinedAudiences: []string{"api"}}, "predefined_audiences"},
		"pattern without a scheme":    {port.PatchTenantCommand{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"*.example.com/cb"}}, "redirect_whitelist"},
		"pattern with traversal":      {port.PatchTenantCommand{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"https://*.example.com/../cb"}}, "redirect_whitelist"},
		"pattern with a fragment":     {port.PatchTenantCommand{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"https://*.example.com/cb#x"}}, "redirect_whitelist"},
		"pattern for a custom scheme": {port.PatchTenantCommand{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"com.app*://cb"}}, "redirect_whitelist"},
		"plain http redirect":         {port.PatchTenantCommand{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"http://example.com/cb"}}, "redirect_whitelist"},
		"default outside list": {port.PatchTenantCommand{Section: port.TenantSectionRedirects, RedirectWhitelist: []string{"https://acme.example.com/cb"},
			DefaultRedirectURI: "https://other.example.com/cb"}, "default_redirect_uri"},
		"unknown section": {port.PatchTenantCommand{Section: "bogus"}, "section"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTenantFixture(t)
			f.forbidSave(t)
			tc.cmd.TenantID, tc.cmd.Actor = f.acme.ID, f.actorOf(f.acme)

			var verr *port.ValidationError
			require.ErrorAs(t, f.svc.PatchTenant(context.Background(), tc.cmd), &verr)
			assert.Contains(t, verr.Fields, tc.field)
		})
	}
}

// The console group of a tenant holds URIs derived from its domain, so a changed domain has to reach the tenant
// service that owns those groups. The admin tenant service only reports the change; it does not know where they live.
func TestPatchTenant_AChangedDomainIsReportedToTheTenantService(t *testing.T) {
	f := newTenantFixture(t)
	f.storage.ResolveTenantByDomainMock.Optional().Return(nil, port.ErrTenantNotFound)
	saved := f.captureSave()
	var followed model.Tenant
	f.tenants.FollowDomainChangeMock.Set(func(_ context.Context, tenant model.Tenant) error {
		followed = tenant
		return nil
	})

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral, Name: "Acme", Domain: "acme.example.net",
	}))

	assert.Equal(t, "acme.example.net", saved.Domain, "the new domain is saved first")
	assert.Equal(t, f.acme.ID, followed.ID)
	assert.Equal(t, "acme.example.net", followed.Domain, "and what is reported is the tenant as saved")
}

func TestPatchTenant_AnUnchangedDomainReportsNothing(t *testing.T) {
	f := newTenantFixture(t)
	f.captureSave()
	f.tenants.FollowDomainChangeMock.Optional().Set(func(context.Context, model.Tenant) error {
		t.Error("nothing derived from the domain has to move when the domain stays")
		return nil
	})

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral, Name: "Acme Corp", Domain: "acme.example.com",
	}))
}

func TestPatchTenant_AFailureToMoveTheConsoleGroupIsReported(t *testing.T) {
	f := newTenantFixture(t)
	f.storage.ResolveTenantByDomainMock.Optional().Return(nil, port.ErrTenantNotFound)
	f.captureSave()
	f.tenants.FollowDomainChangeMock.Return(port.ErrGroupNotFound)

	err := f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral, Name: "Acme", Domain: "acme.example.net",
	})

	assert.ErrorIs(t, err, port.ErrGroupNotFound, "the operator learns that the console group still points at the old domain")
}

func TestPatchTenant_DomainMustBeFree(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)
	f.storage.ResolveTenantByDomainMock.Return(&f.globex, nil)

	err := f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral, Name: "Acme", Domain: "globex.example.com",
	})
	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields["domain"], "already uses")
}

func TestPatchTenant_NonSystemTenantsCannotEditOthers(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)

	err := f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.globex.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral, Name: "Hijacked", Domain: "globex.example.com",
	})
	assert.ErrorIs(t, err, port.ErrForbidden)

	err = f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{TenantID: uuid.New(), Actor: f.actorOf(f.acme), Section: port.TenantSectionGeneral})
	assert.ErrorIs(t, err, port.ErrForbidden)
}

func TestPatchTenant_SystemTenantCanEditOthers(t *testing.T) {
	f := newTenantFixture(t)
	f.storage.ResolveTenantByDomainMock.Optional().Return(&f.globex, nil)
	saved := f.captureSave()

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.globex.ID, Actor: f.actorOf(f.system), Section: port.TenantSectionGeneral, Name: "Globex Inc", Domain: "globex.example.com",
	}))
	assert.Equal(t, f.globex.ID, saved.ID)
	assert.Equal(t, "Globex Inc", saved.Name)
}

func TestPatchTenant_SystemTenantKeepsItsDomainAndAdminRedirects(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)
	f.system.Config.RedirectWhitelist = []string{"https://admin.example.com/admin", "https://admin.example.com/oauth/federation/callback"}

	err := f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.system.ID, Actor: f.actorOf(f.system), Section: port.TenantSectionGeneral, Name: "Renamed", Domain: "other.example.com",
	})
	assert.ErrorIs(t, err, port.ErrSystemManaged, "the domain of the administrative tenant is fixed")

	err = f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.system.ID, Actor: f.actorOf(f.system), Section: port.TenantSectionRedirects,
		RedirectWhitelist: []string{"https://admin.example.com/admin"},
	})
	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Contains(t, verr.Fields["redirect_whitelist"], "must keep", "the console must not be able to lock itself out")
}

func TestPatchTenant_SystemTenantMayStillBeRenamed(t *testing.T) {
	f := newTenantFixture(t)
	saved := f.captureSave()

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.system.ID, Actor: f.actorOf(f.system), Section: port.TenantSectionGeneral, Name: "Platform", Domain: "admin.example.com",
	}))
	assert.Equal(t, "Platform", saved.Name)
	assert.True(t, saved.IsSystem)
}

func TestPatchTenant_SignupDelegatesSoClosingKeepsItsSideEffect(t *testing.T) {
	f := newTenantFixture(t)
	f.forbidSave(t)
	f.tenants.ToggleSignupMock.Expect(context.Background(), f.acme.ID, false).Return(&f.acme, nil)

	require.NoError(t, f.svc.PatchTenant(context.Background(), port.PatchTenantCommand{
		TenantID: f.acme.ID, Actor: f.actorOf(f.acme), Section: port.TenantSectionSignup, AllowSignup: false,
	}))
}
