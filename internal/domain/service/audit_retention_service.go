package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// AuditRetentionPolicy says how long events are kept, per class, and how far ahead partitions are made.
type AuditRetentionPolicy struct {
	Standard    time.Duration
	Noisy       time.Duration
	MonthsAhead int
}

// Validate refuses a policy that would keep events too briefly, or the noisy ones longer than the standard ones.
func (p AuditRetentionPolicy) Validate() error {
	if p.Standard < model.MinAuditRetention || p.Noisy < model.MinAuditRetention {
		return fmt.Errorf("audit retention (standard %s, noisy %s) must be at least %s for every class", p.Standard, p.Noisy, model.MinAuditRetention)
	}
	if p.Noisy > p.Standard {
		return fmt.Errorf("audit retention of the noisy events (%s) must not be longer than that of the others (%s)", p.Noisy, p.Standard)
	}
	if p.MonthsAhead < 1 {
		return errors.New("audit partitions must be created at least one month ahead")
	}
	return nil
}

// AuditRetentionService keeps the audit trail within its retention: it makes the partitions that the coming months need,
// has the expired ones dropped, and says in the trail itself what was dropped.
type AuditRetentionService struct {
	retention   port.AuditRetention
	storage     port.Storage
	event       port.Event
	clock       port.Clock
	policy      AuditRetentionPolicy
	adminDomain string
}

func NewAuditRetentionService(r port.AuditRetention, s port.Storage, e port.Event, cl port.Clock, policy AuditRetentionPolicy, adminDomain string) *AuditRetentionService {
	return &AuditRetentionService{retention: r, storage: s, event: e, clock: cl, policy: policy, adminDomain: adminDomain}
}

// Maintain runs one maintenance of the trail. A failure to say what was dropped does not undo the dropping.
func (s *AuditRetentionService) Maintain(ctx context.Context) (port.AuditMaintenanceResult, error) {
	now := s.clock.Now().UTC()
	result, err := s.retention.MaintainAuditPartitions(ctx, port.AuditMaintenancePlan{
		Now:         now,
		MonthsAhead: s.policy.MonthsAhead,
		Cutoffs: map[model.AuditRetentionClass]time.Time{
			model.AuditRetentionStandard: now.Add(-s.policy.Standard),
			model.AuditRetentionNoisy:    now.Add(-s.policy.Noisy),
		},
	})
	if err != nil {
		return result, fmt.Errorf("audit_retention: maintenance failed: %w", err)
	}
	if result.PartitionsDropped > 0 {
		s.reportPurged(ctx, now, result)
	}
	return result, nil
}

// totals is what was dropped of one tenant, per class.
type purgedTotals struct {
	standard, noisy int64
}

// reportPurged publishes one event per tenant that lost events, in the trail of that tenant. Tenants that no longer exist
// have no trail to say it in: what was dropped of them is said once, in the trail of the administrative tenant.
func (s *AuditRetentionService) reportPurged(ctx context.Context, now time.Time, result port.AuditMaintenanceResult) {
	perTenant := map[uuid.UUID]*purgedTotals{}
	for _, p := range result.Purged {
		t := perTenant[p.TenantID]
		if t == nil {
			t = &purgedTotals{}
			perTenant[p.TenantID] = t
		}
		if p.Class == model.AuditRetentionNoisy {
			t.noisy += p.Rows
		} else {
			t.standard += p.Rows
		}
	}
	admin, err := s.storage.ResolveTenantByDomain(ctx, s.adminDomain)
	if err != nil {
		slog.Error("audit_retention: cannot say what was dropped, the administrative tenant is not found", "error", err)
		return
	}
	var gone purgedTotals
	for id, t := range perTenant {
		tenant, err := s.storage.ResolveTenantByUUID(ctx, id)
		if err != nil || tenant == nil {
			gone.standard += t.standard
			gone.noisy += t.noisy
			continue
		}
		s.publishPurged(ctx, now, tenant, *t, "")
	}
	if gone.standard+gone.noisy > 0 {
		s.publishPurged(ctx, now, admin, gone, "deleted_tenants")
	}
}

func (s *AuditRetentionService) publishPurged(ctx context.Context, now time.Time, tenant *model.Tenant, t purgedTotals, scope string) {
	details := map[string]string{
		"standard_events":  strconv.FormatInt(t.standard, 10),
		"noisy_events":     strconv.FormatInt(t.noisy, 10),
		"standard_cutoff":  now.Add(-s.policy.Standard).Format(time.RFC3339),
		"noisy_cutoff":     now.Add(-s.policy.Noisy).Format(time.RFC3339),
		"standard_kept_as": s.policy.Standard.String(),
		"noisy_kept_as":    s.policy.Noisy.String(),
	}
	if scope != "" {
		details["scope"] = scope
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID:     tenant.ID,
		TenantDomain: tenant.Domain,
		Type:         model.AuditRetentionPurgedEvent,
		Outcome:      model.AuditOutcomeSuccess,
		Severity:     model.AuditSeverityNotice,
		Actor:        port.AuditActor{Kind: model.AuditActorSystem, ID: "audit-retention"},
		Details:      details,
	})
}

// WarnIfExposed says, loudly, when the database role of the server could change or drop the audit trail, which is the
// case until the role split of the blueprint is in place. It returns what the role may do.
func WarnIfExposed(ctx context.Context, protection port.AuditProtection) []string {
	exposures, err := protection.AuditTrailExposures(ctx)
	if err != nil {
		slog.Error("audit: could not check what the database role of the server may do to the audit trail", "error", err)
		return nil
	}
	if len(exposures) > 0 {
		slog.Warn("audit: the database role of the server may change the audit trail, so a compromised server could erase its own traces: apply the role split of docs/architecture_blueprint.md section 8.12", "may", exposures)
	}
	return exposures
}
