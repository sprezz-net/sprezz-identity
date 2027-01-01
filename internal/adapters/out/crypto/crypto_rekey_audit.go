package crypto

import (
	"context"
	"strconv"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// rekeyActor is who the events of a run name. The command is run by an operator on a machine, and nothing in the process
// knows who; the event says what did it.
var rekeyActor = port.AuditActor{Kind: model.AuditActorSystem, ID: "rekey-command"}

// WithAudit gives the engine the place where a run is published. Only a run that writes (Apply) is published: a run
// without it changes nothing, and must not leave a trail that says it did.
func (r *Rekeyer) WithAudit(e port.Event) *Rekeyer {
	r.event = e
	return r
}

// auditRunStarted publishes the start of a run that writes, once, in the trail of the administrative tenant: it is a fact of
// the whole server and not of one tenant. It is what shows that a run began when it was interrupted and no tenant was
// reported after it.
func (r *Rekeyer) auditRunStarted(ctx context.Context, tenants []model.Tenant, selected int, opts port.RekeyOptions) {
	if r.event == nil || !opts.Apply {
		return
	}
	admin := adminTenantOf(tenants, r.signer.adminDomain)
	if admin == nil {
		return
	}
	port.PublishAudit(ctx, r.event, port.AuditEvent{
		TenantID:     admin.ID,
		TenantDomain: admin.Domain,
		Type:         model.RekeyStartedEvent,
		Outcome:      model.AuditOutcomeSuccess,
		Severity:     model.AuditSeverityNotice,
		Actor:        rekeyActor,
		Details: map[string]string{
			"tenants":             strconv.Itoa(selected),
			"only_tenant":         opts.Tenant,
			"rotate_deks":         strconv.FormatBool(opts.RotateDEKs),
			"rotate_signing_keys": strconv.FormatBool(opts.RotateSigningKeys),
			"retire_demoted":      strconv.FormatBool(opts.RetireDemoted),
			"previous_master_key": strconv.FormatBool(r.signer.previousMasterKey != nil),
		},
	})
}

// auditTenantDone publishes what a run did to one tenant, in the trail of that tenant: a RekeyCompletedEvent when it changed
// something, a RekeyFailedEvent when it did not get done, and nothing for a tenant that had nothing to change. Only counts
// and names are recorded, never a key, a nonce or a wrapped key.
func (r *Rekeyer) auditTenantDone(ctx context.Context, tenant model.Tenant, result port.TenantRekey, opts port.RekeyOptions) {
	if r.event == nil || !opts.Apply {
		return
	}
	event := port.AuditEvent{
		TenantID:     tenant.ID,
		TenantDomain: tenant.Domain,
		Actor:        rekeyActor,
		Details: map[string]string{
			"dek_rotated":           strconv.FormatBool(result.DEKRotated),
			"dek_rewrapped":         strconv.FormatBool(result.Rewrapped),
			"was_wrapped_previous":  strconv.FormatBool(result.WrappedWithPrevious),
			"signing_keys_resealed": strconv.Itoa(result.KeysResealed),
			"signing_keys_staged":   strconv.Itoa(result.KeysStaged),
			"signing_keys_retired":  strconv.FormatInt(result.KeysRetired, 10),
		},
	}
	switch {
	case result.Err != nil:
		event.Type, event.Outcome, event.Severity = model.RekeyFailedEvent, model.AuditOutcomeFailure, model.AuditSeverityWarning
		event.Reason = rekeyFailureReason(result.Err)
	case result.Changed():
		event.Type, event.Outcome, event.Severity = model.RekeyCompletedEvent, model.AuditOutcomeSuccess, model.AuditSeverityNotice
	default:
		return
	}
	port.PublishAudit(ctx, r.event, event)
}

// rekeyFailureReason names the kind of failure as a code. The text of the error is not recorded: it names the tenant and the
// step and wraps whatever the storage said, and a code is what an alert matches on.
func rekeyFailureReason(err error) string {
	message := err.Error()
	switch {
	case strings.Contains(message, "neither SPREZZ_MASTER_KEY nor"):
		return "dek_not_opened_by_any_master_key"
	case strings.Contains(message, "keeps being replaced"):
		return "dek_contended"
	case strings.Contains(message, "stage new signing keys"):
		return "stage_signing_keys_failed"
	case strings.Contains(message, "retire the demoted"):
		return "retire_demoted_failed"
	default:
		return "rekey_failed"
	}
}

func adminTenantOf(tenants []model.Tenant, domain string) *model.Tenant {
	for i := range tenants {
		if strings.EqualFold(tenants[i].Domain, domain) {
			return &tenants[i]
		}
	}
	return nil
}
