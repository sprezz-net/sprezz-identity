package service

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The audiences of a token: what the command says if it says anything, and otherwise the client first and then the audiences of
// its group, without the client twice.
func TestAudiencesFor_TheClientFirstThenTheAudiencesOfTheGroup(t *testing.T) {
	cases := map[string]struct {
		override []string
		allowed  []string
		want     []string
	}{
		"the command decides":      {[]string{"https://a"}, []string{"https://b"}, []string{"https://a"}},
		"the client and the group": {nil, []string{"https://api", "https://other"}, []string{"app", "https://api", "https://other"}},
		"the client is not twice":  {nil, []string{"app", "https://api"}, []string{"app", "https://api"}},
		"a group with none":        {nil, nil, []string{"app"}},
		"an empty override":        {[]string{}, []string{"https://api"}, []string{"app", "https://api"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := audiencesFor(mintTokensCommand{ClientID: "app", OverrideAudiences: tc.override}, &model.ApplicationGroup{AllowedAudiences: tc.allowed})

			assert.Equal(t, tc.want, got)
		})
	}
}

// A switched-off application is refused at each of its three levels, with the answer of an invalid grant and the reason.
func TestResolveMintTarget_RefusesAnApplicationThatIsSwitchedOffAtAnyLevel(t *testing.T) {
	cases := map[string]struct {
		switchOff func(*model.Application, *model.ApplicationProfile, *model.ApplicationGroup)
		message   string
	}{
		"application": {func(a *model.Application, _ *model.ApplicationProfile, _ *model.ApplicationGroup) {
			a.IsEnabled = false
		}, "target application is disabled"},
		"group": {func(_ *model.Application, _ *model.ApplicationProfile, g *model.ApplicationGroup) {
			g.IsEnabled = false
		}, "target application group is disabled"},
		"profile": {func(_ *model.Application, p *model.ApplicationProfile, _ *model.ApplicationGroup) {
			p.IsEnabled = false
		}, "target application profile is disabled"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newRefreshWorld(t)
			app, profile, group := *w.app, *w.profile, *w.group
			tc.switchOff(&app, &profile, &group)

			_, err := w.svc.resolveMintTarget(context.Background(), w.tenant, mintTokensCommand{
				ClientID: refreshTestClient, Application: &app, ApplicationProfile: &profile, ApplicationGroup: &group,
			})

			require.ErrorIs(t, err, port.ErrInvalidGrant)
			assert.ErrorIs(t, err, port.ErrClientDisabled)
			assert.ErrorContains(t, err, tc.message)
		})
	}
}

// What the command does not bring is read from the storage, and a client that is not there is a fault of the request and not a
// disabled application.
func TestResolveMintTarget_ReadsWhatTheCommandDoesNotBring(t *testing.T) {
	w := newRefreshWorld(t)

	target, err := w.svc.resolveMintTarget(context.Background(), w.tenant, mintTokensCommand{ClientID: refreshTestClient})
	require.NoError(t, err)
	assert.Equal(t, w.app.ID, target.app.ID)
	assert.Equal(t, w.group.ID, target.group.ID)

	_, err = w.svc.resolveMintTarget(context.Background(), w.tenant, mintTokensCommand{ClientID: "no-such-client"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "target client application unresolvable")
	assert.NotErrorIs(t, err, port.ErrClientDisabled)
}

// A token for a machine has no ID token and no refresh token, and says nothing of a person; one for a person whose scopes hold
// openid has both.
func TestMintTokens_WhatEachKindOfSubjectGets(t *testing.T) {
	w := newRefreshWorld(t)
	w.ensureUser()
	mint := func(machine bool, subject string, scopes ...string) *model.TokenSetResponse {
		tokens, err := w.svc.mintTokensFromSession(context.Background(), w.tenant, mintTokensCommand{
			ClientID: refreshTestClient, Subject: subject, Scopes: scopes, PartitionAlias: w.partition.AliasName,
			IsMachineToMachine: machine, Grant: model.GrantTypeAuthorizationCode,
		})
		require.NoError(t, err)
		return tokens
	}

	machine := mint(true, refreshTestClient, "api.read")
	assert.NotEmpty(t, machine.AccessToken)
	assert.Empty(t, machine.IDToken)
	assert.Empty(t, machine.RefreshToken)

	person := mint(false, w.userID.String(), "openid", "offline_access")
	assert.NotEmpty(t, person.IDToken)
	assert.NotEmpty(t, person.RefreshToken)

	noOpenID := mint(false, w.userID.String(), "api.read")
	assert.Empty(t, noOpenID.IDToken, "no openid, no ID token")
	assert.NotEmpty(t, noOpenID.RefreshToken)

	notAUser := mint(false, "not-a-uuid", "openid")
	assert.Empty(t, notAUser.IDToken, "a subject that is not a user has no ID token")
}
