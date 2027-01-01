package crypto

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// maxRekeyAttempts is how often the command starts a step of one tenant over when another writer replaced the data
// encryption key of the tenant after it was read. Nodes that create keys at that moment are the only such writers, and
// they are done in a moment.
const maxRekeyAttempts = 3

// Rekeyer replaces the keys that protect the keys of the tenants. It is the engine of the rekey command and runs
// nowhere else. Every step of one tenant is atomic in storage, so a run that stops halfway leaves every tenant readable,
// and the same run can be started again.
type Rekeyer struct {
	signer  *JWTSigner
	storage port.KeyRekeyStorage
	// event is where a run that writes is published. Nil means it is not.
	event port.Event
}

// Ensure Rekeyer satisfies port.KeyRekeyer at compile time.
var _ port.KeyRekeyer = (*Rekeyer)(nil)

// NewRekeyer builds the engine over a signer, which holds the master key and the previous one, and a storage.
func NewRekeyer(signer *JWTSigner, storage port.KeyRekeyStorage) *Rekeyer {
	return &Rekeyer{signer: signer, storage: storage}
}

// Rekey does what the options say for one tenant or all of them. A tenant that fails is reported and does not stop the
// others; the error is only for a run that could not start.
func (r *Rekeyer) Rekey(ctx context.Context, opts port.RekeyOptions) (port.RekeyReport, error) {
	if opts.RotateSigningKeys && opts.LeadTime <= 0 {
		return port.RekeyReport{}, errors.New("rekey: the lead time of new signing keys must be positive")
	}
	tenants, err := r.storage.GetAllTenants(ctx)
	if err != nil {
		return port.RekeyReport{}, fmt.Errorf("rekey: list the tenants: %w", err)
	}
	selected, err := selectTenants(tenants, opts.Tenant)
	if err != nil {
		return port.RekeyReport{}, err
	}
	var report port.RekeyReport
	r.auditRunStarted(ctx, tenants, len(selected), opts)
	for _, tenant := range selected {
		if err := ctx.Err(); err != nil {
			return report, fmt.Errorf("rekey: stopped before %s: %w", tenant.Domain, err)
		}
		result := r.rekeyTenant(ctx, tenant, opts)
		r.auditTenantDone(ctx, tenant, result, opts)
		report.Tenants = append(report.Tenants, result)
	}
	return report, nil
}

// selectTenants returns the tenant with the given domain, or all of them when none is given.
func selectTenants(tenants []model.Tenant, domain string) ([]model.Tenant, error) {
	if domain == "" {
		return tenants, nil
	}
	for _, t := range tenants {
		if strings.EqualFold(t.Domain, domain) {
			return []model.Tenant{t}, nil
		}
	}
	return nil, fmt.Errorf("rekey: there is no tenant with the domain %s", domain)
}

// rekeyTenant runs the steps of the options on one tenant, in the order a rotation needs: the DEK first, so that the keys
// staged next are sealed with the new one, then the new signing keys, then the retirement of the old ones.
func (r *Rekeyer) rekeyTenant(ctx context.Context, tenant model.Tenant, opts port.RekeyOptions) port.TenantRekey {
	result := port.TenantRekey{Domain: tenant.Domain}
	hasKeys, err := r.rekeyDEK(ctx, tenant.ID, opts, &result)
	if err != nil {
		result.Err = fmt.Errorf("%s: %w", tenant.Domain, err)
		return result
	}
	if !hasKeys {
		result.Note = "the tenant has no keys yet"
		return result
	}
	if opts.RotateSigningKeys {
		if err := r.stageNewKeys(ctx, tenant, opts, &result); err != nil {
			result.Err = fmt.Errorf("%s: stage new signing keys: %w", tenant.Domain, err)
			return result
		}
	}
	if opts.RetireDemoted {
		if err := r.retireDemoted(ctx, tenant.ID, opts, &result); err != nil {
			result.Err = fmt.Errorf("%s: retire the demoted signing keys: %w", tenant.Domain, err)
		}
	}
	return result
}

// currentDEK reads and unwraps the data encryption key of a tenant. It says whether the tenant has one, and whether the
// previous master key was the one that opened it.
func (r *Rekeyer) currentDEK(ctx context.Context, tenantID uuid.UUID) (dek tenantKey, wrappedWithPrevious, found bool, err error) {
	encDEK, nonce, err := r.storage.GetTenantDEK(ctx, tenantID)
	if err != nil {
		return tenantKey{}, false, false, fmt.Errorf("read the data encryption key: %w", err)
	}
	if len(encDEK) == 0 {
		return tenantKey{}, false, false, nil
	}
	key, previous, err := r.signer.unwrapDEK(encDEK, nonce)
	if err != nil {
		return tenantKey{}, false, true, fmt.Errorf("the data encryption key is opened by neither SPREZZ_MASTER_KEY nor SPREZZ_MASTER_KEY_PREVIOUS: %w", err)
	}
	return tenantKey{key: key, nonce: nonce}, previous, true, nil
}
