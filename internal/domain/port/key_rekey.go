package port

import (
	"context"
	"time"
)

// RekeyOptions say what a run of the rekey command does. With none of the Rotate and Retire options it wraps the data
// encryption key (DEK) of every tenant with SPREZZ_MASTER_KEY, where it is wrapped with the previous key still.
type RekeyOptions struct {
	// Apply writes the changes. Without it nothing is written and the report says what would change.
	Apply bool
	// RotateDEKs gives every tenant a new DEK and encrypts all its signing keys again with it.
	RotateDEKs bool
	// RotateSigningKeys stages new signing keys for every tenant now, whatever the age of the current ones.
	RotateSigningKeys bool
	// RetireDemoted stops every demoted signing key from verifying now, instead of after the retention.
	RetireDemoted bool
	// Tenant limits the run to the tenant with this domain; empty means every tenant.
	Tenant string
	// LeadTime is how long the keys staged by RotateSigningKeys are published before they sign.
	LeadTime time.Duration
}

// TenantRekey is what a run did to one tenant, or, without Apply, what it would do.
type TenantRekey struct {
	Domain string
	// Note says why nothing was done, for a tenant that has nothing to change.
	Note string
	// WrappedWithPrevious is true when the DEK was wrapped with the previous master key.
	WrappedWithPrevious bool
	// Rewrapped is true when the DEK was wrapped with the current master key, which it was not.
	Rewrapped bool
	// DEKRotated is true when the tenant got a new DEK, and KeysResealed is how many signing keys were encrypted again.
	DEKRotated   bool
	KeysResealed int
	// KeysStaged is how many new signing keys were staged, and KeysRetired how many demoted keys stopped verifying.
	KeysStaged  int
	KeysRetired int64
	// Err is why the tenant was not done. Whatever was written before it stays: every step is atomic.
	Err error
}

// Changed reports whether the tenant had anything done to it.
func (t TenantRekey) Changed() bool {
	return t.Rewrapped || t.DEKRotated || t.KeysStaged > 0 || t.KeysRetired > 0
}

// RekeyReport is the result of a run, one entry per tenant.
type RekeyReport struct {
	Tenants []TenantRekey
}

// Failed counts the tenants that were not done.
func (r RekeyReport) Failed() int {
	failed := 0
	for _, t := range r.Tenants {
		if t.Err != nil {
			failed++
		}
	}
	return failed
}

// Changed counts the tenants that had something done to them.
func (r RekeyReport) Changed() int {
	changed := 0
	for _, t := range r.Tenants {
		if t.Err == nil && t.Changed() {
			changed++
		}
	}
	return changed
}

// KeyRekeyer replaces the keys that protect the keys of the tenants: the master key that wraps the DEKs, the DEKs that
// encrypt the signing keys, and the signing keys. It runs from the command line, never inside the server.
type KeyRekeyer interface {
	// Rekey does what the options say, for one tenant or all, and reports it. A tenant that fails does not stop the
	// others. It returns an error only when the run could not start.
	Rekey(ctx context.Context, opts RekeyOptions) (RekeyReport, error)
}
