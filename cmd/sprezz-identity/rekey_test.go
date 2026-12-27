package main

import (
	"bytes"
	"errors"
	"flag"
	"testing"
	"time"

	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRekeyFlags_NothingIsWrittenByDefault(t *testing.T) {
	opts, err := rekeyFlags(nil, 15*time.Minute, &bytes.Buffer{})

	require.NoError(t, err)
	assert.Equal(t, port.RekeyOptions{LeadTime: 15 * time.Minute}, opts)
}

func TestRekeyFlags_EveryFlagOfTheDocumentedRunbookIsAccepted(t *testing.T) {
	opts, err := rekeyFlags([]string{"--apply", "--rotate-deks", "--rotate-signing-keys", "--retire-demoted", "--tenant", "id.example.com"}, time.Hour, &bytes.Buffer{})

	require.NoError(t, err)
	assert.Equal(t, port.RekeyOptions{
		Apply: true, RotateDEKs: true, RotateSigningKeys: true, RetireDemoted: true, Tenant: "id.example.com", LeadTime: time.Hour,
	}, opts)
}

func TestRekeyFlags_SingleDashAndDoubleDashAreTheSame(t *testing.T) {
	opts, err := rekeyFlags([]string{"-apply", "-rotate-deks"}, time.Minute, &bytes.Buffer{})

	require.NoError(t, err)
	assert.True(t, opts.Apply)
	assert.True(t, opts.RotateDEKs)
}

func TestRekeyFlags_RefuseWhatTheyDoNotKnow(t *testing.T) {
	for name, args := range map[string][]string{
		"an unknown flag":      {"--apply-now"},
		"a stray argument":     {"everything"},
		"a flag without value": {"--tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer

			_, err := rekeyFlags(args, time.Minute, &stderr)

			require.Error(t, err)
			assert.False(t, errors.Is(err, flag.ErrHelp))
		})
	}
}

func TestRekeyFlags_HelpPrintsTheUsage(t *testing.T) {
	var stderr bytes.Buffer

	_, err := rekeyFlags([]string{"-h"}, time.Minute, &stderr)

	require.ErrorIs(t, err, flag.ErrHelp)
	assert.Contains(t, stderr.String(), "usage: sprezz-identity rekey")
	assert.Contains(t, stderr.String(), "-rotate-deks")
	assert.Contains(t, stderr.String(), "-retire-demoted")
}

func TestPrintRekeyReport_ADryRunSaysWhatItWouldDoAndThatItWroteNothing(t *testing.T) {
	var out bytes.Buffer
	report := port.RekeyReport{Tenants: []port.TenantRekey{
		{Domain: "id.example.com", Rewrapped: true},
		{Domain: "acme.example.com", Rewrapped: true},
	}}

	printRekeyReport(&out, port.RekeyOptions{}, report)

	assert.Equal(t, `rekey: dry run, nothing was written (add -apply to do it)
  id.example.com                           would wrap the data encryption key with the master key
  acme.example.com                         would wrap the data encryption key with the master key
rekey: 2 tenant(s), 2 changed, 0 failed
`, out.String())
}

func TestPrintRekeyReport_ARotationSaysWhatItDid(t *testing.T) {
	var out bytes.Buffer
	report := port.RekeyReport{Tenants: []port.TenantRekey{
		{Domain: "id.example.com", DEKRotated: true, KeysResealed: 6, KeysStaged: 3},
	}}

	printRekeyReport(&out, port.RekeyOptions{Apply: true, RotateDEKs: true, RotateSigningKeys: true}, report)

	assert.Equal(t, `rekey: applied
  id.example.com                           replaced the data encryption key (6 signing key(s) encrypted again); staged 3 new signing key(s)
rekey: 1 tenant(s), 1 changed, 0 failed
`, out.String())
}

func TestPrintRekeyReport_RetiringSaysHowManyKeysStoppedVerifying(t *testing.T) {
	var out bytes.Buffer
	report := port.RekeyReport{Tenants: []port.TenantRekey{{Domain: "id.example.com", KeysRetired: 3}}}

	printRekeyReport(&out, port.RekeyOptions{Apply: true, RetireDemoted: true}, report)

	assert.Contains(t, out.String(), "retired 3 demoted signing key(s)")
}

func TestPrintRekeyReport_AFailureNamesTheTenantAndTheCauseAndNeverAKey(t *testing.T) {
	var out bytes.Buffer
	report := port.RekeyReport{Tenants: []port.TenantRekey{
		{Domain: "id.example.com", Rewrapped: true},
		{Domain: "broken.example.com", Err: errors.New("broken.example.com: the data encryption key is opened by neither SPREZZ_MASTER_KEY nor SPREZZ_MASTER_KEY_PREVIOUS")},
		{Domain: "done.example.com", Note: "the data encryption key is wrapped with SPREZZ_MASTER_KEY already"},
	}}

	printRekeyReport(&out, port.RekeyOptions{Apply: true}, report)

	assert.Contains(t, out.String(), "FAILED: broken.example.com: the data encryption key is opened by neither")
	assert.Contains(t, out.String(), "nothing to do: the data encryption key is wrapped with SPREZZ_MASTER_KEY already")
	assert.Contains(t, out.String(), "3 tenant(s), 1 changed, 1 failed")
}

func TestRekeyExitCode(t *testing.T) {
	failing := port.RekeyReport{Tenants: []port.TenantRekey{{Domain: "a", Err: errors.New("x")}}}
	fine := port.RekeyReport{Tenants: []port.TenantRekey{{Domain: "a", Rewrapped: true}}}

	t.Run("a failed tenant makes the exit code not zero", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		assert.Equal(t, exitFailed, rekeyExitCode(port.RekeyOptions{Apply: true}, failing, true, &stdout, &stderr))
		assert.Contains(t, stderr.String(), "1 tenant(s) failed")
		assert.Empty(t, stdout.String(), "and it does not say the previous key can go")
	})
	t.Run("a finished run with the previous key set says to remove it", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		assert.Equal(t, exitOK, rekeyExitCode(port.RekeyOptions{Apply: true}, fine, true, &stdout, &stderr))
		assert.Contains(t, stdout.String(), "remove SPREZZ_MASTER_KEY_PREVIOUS")
	})
	t.Run("a dry run, or a run on one tenant, does not say it", func(t *testing.T) {
		for _, opts := range []port.RekeyOptions{{}, {Apply: true, Tenant: "a"}} {
			var stdout, stderr bytes.Buffer
			assert.Equal(t, exitOK, rekeyExitCode(opts, fine, true, &stdout, &stderr))
			assert.Empty(t, stdout.String())
		}
	})
	t.Run("without a previous key there is nothing to remove", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		assert.Equal(t, exitOK, rekeyExitCode(port.RekeyOptions{Apply: true}, fine, false, &stdout, &stderr))
		assert.Empty(t, stdout.String())
	})
}
