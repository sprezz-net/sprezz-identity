package main

import (
	"fmt"
	"io"
	"strings"

	"sprezz-identity/internal/domain/port"
)

// printRekeyReport writes what the run did, one line per tenant. It never prints a key.
func printRekeyReport(w io.Writer, opts port.RekeyOptions, report port.RekeyReport) {
	mode := "dry run, nothing was written (add -apply to do it)"
	if opts.Apply {
		mode = "applied"
	}
	say(w, "rekey: %s\n", mode)
	for _, t := range report.Tenants {
		say(w, "  %-40s %s\n", t.Domain, describeTenantRekey(opts, t))
	}
	say(w, "rekey: %d tenant(s), %d changed, %d failed\n", len(report.Tenants), report.Changed(), report.Failed())
}

// describeTenantRekey is the one-line account of what happened to a tenant.
func describeTenantRekey(opts port.RekeyOptions, t port.TenantRekey) string {
	if t.Err != nil {
		return "FAILED: " + t.Err.Error()
	}
	verb := func(done, would string) string {
		if opts.Apply {
			return done
		}
		return would
	}
	var parts []string
	if t.Rewrapped {
		parts = append(parts, verb("wrapped", "would wrap")+" the data encryption key with the master key")
	}
	if t.DEKRotated {
		parts = append(parts, fmt.Sprintf("%s the data encryption key (%d signing key(s) encrypted again)", verb("replaced", "would replace"), t.KeysResealed))
	}
	if t.KeysStaged > 0 {
		parts = append(parts, fmt.Sprintf("%s %d new signing key(s)", verb("staged", "would stage"), t.KeysStaged))
	}
	if opts.RetireDemoted {
		parts = append(parts, fmt.Sprintf("%s %d demoted signing key(s)", verb("retired", "would retire"), t.KeysRetired))
	}
	if len(parts) == 0 {
		return "nothing to do: " + t.Note
	}
	return strings.Join(parts, "; ")
}
