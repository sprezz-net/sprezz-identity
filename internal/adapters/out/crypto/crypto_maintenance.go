package crypto

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// maxTenantsStagedPerRun bounds the work of one maintenance run: creating the keys of a tenant takes a few hundred
// milliseconds, so a server that was not maintained for long catches up over a few runs instead of one very long one.
const maxTenantsStagedPerRun = 100

// MaintainKeys keeps the signing keys of every tenant moving. It stages the next keys of the tenants whose signing keys
// reached the rotation interval of age, starts signing with the staged keys whose lead time has passed, retires the keys
// demoted longer than the retention ago and brings this node's keyrings in line with storage. Nodes may run it at the
// same time: storage lets one of them stage and one of them activate, and the others find the work done.
func (s *JWTSigner) MaintainKeys(ctx context.Context, policy port.KeyPolicy) (port.KeyMaintenance, error) {
	var done port.KeyMaintenance
	now := s.clock.Now()
	var errs []error

	staged, err := s.stageNextKeys(ctx, now, policy)
	done.Staged = staged
	if err != nil {
		errs = append(errs, err)
	}
	if done.Activated, err = s.storage.ActivateSigningKeys(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("activate keys: %w", err))
	}
	s.auditKeyCount(ctx, model.SigningKeyActivatedEvent, done.Activated)
	if done.Retired, err = s.storage.RetireSigningKeys(ctx, now.Add(-policy.Retention)); err != nil {
		errs = append(errs, fmt.Errorf("retire keys: %w", err))
	}
	s.auditKeyCount(ctx, model.SigningKeyRetiredEvent, done.Retired)
	if err := s.refreshKeyrings(ctx); err != nil {
		errs = append(errs, err)
	}
	return done, errors.Join(errs...)
}

// stageNextKeys creates and publishes the next keys of the tenants that are due. A tenant that fails does not hold up the
// others: the failures are returned together.
func (s *JWTSigner) stageNextKeys(ctx context.Context, now time.Time, policy port.KeyPolicy) (int, error) {
	due, err := s.storage.TenantsDueForNextKeys(ctx, now.Add(-policy.RotationInterval), maxTenantsStagedPerRun)
	if err != nil {
		return 0, fmt.Errorf("stage keys: %w", err)
	}
	var errs []error
	staged := 0
	for _, tenantID := range due {
		if err := ctx.Err(); err != nil {
			return staged, errors.Join(append(errs, err)...)
		}
		ok, err := s.stageTenantKeys(ctx, tenantID, now.Add(policy.LeadTime))
		if err != nil {
			errs = append(errs, fmt.Errorf("stage keys of tenant %s: %w", tenantID, err))
			continue
		}
		if ok {
			staged++
		}
	}
	return staged, errors.Join(errs...)
}

// stageTenantKeys creates the next key of every supported algorithm for a tenant and stores them as staged keys that start
// signing at activatesAt. It reports false when another node staged first.
func (s *JWTSigner) stageTenantKeys(ctx context.Context, tenantID uuid.UUID, activatesAt time.Time) (bool, error) {
	tenantModel, err := s.storage.ResolveTenantByUUID(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("resolve tenant: %w", err)
	}
	dek, err := s.tenantDEK(ctx, tenantID)
	if err != nil {
		return false, err
	}
	records, err := s.stagedKeys(tenantModel.Domain, dek, activatesAt)
	if err != nil {
		return false, err
	}
	if err := s.storage.StageSigningKeys(ctx, tenantID, records); err != nil {
		// Another node staged first, or the DEK was replaced after it was read, so the keys just made are sealed with a key
		// that is gone and storage refused them. The tenant is still due: the next run makes them again.
		if errors.Is(err, port.ErrSigningKeyConflict) || errors.Is(err, port.ErrDEKChanged) {
			return false, nil
		}
		return false, err
	}
	s.auditKeysStaged(ctx, tenantModel, records, activatesAt)
	return true, nil
}

// stagedKeys creates the next key of every supported algorithm for a tenant, as the records of staged keys: published,
// not signing, and signing from activatesAt.
func (s *JWTSigner) stagedKeys(issuer string, dek tenantKey, activatesAt time.Time) ([]model.SigningKey, error) {
	fresh, err := s.generateKeySet(issuer, dek)
	if err != nil {
		return nil, err
	}
	for i := range fresh.records {
		fresh.records[i].IsActiveSigning = false
		fresh.records[i].ActivatesAt = activatesAt
	}
	return fresh.records, nil
}

// refreshKeyrings brings the keyring of every tenant this node has loaded in line with storage: a staged key that became
// active starts signing, a staged key is published, and a retired or demoted key leaves memory, its private key too.
func (s *JWTSigner) refreshKeyrings(ctx context.Context) error {
	s.mu.RLock()
	domains := make([]string, 0, len(s.keyrings))
	for domain := range s.keyrings {
		domains = append(domains, domain)
	}
	s.mu.RUnlock()

	var errs []error
	for _, domain := range domains {
		if err := s.refreshKeyring(ctx, domain); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// refreshKeyring brings the keyring of one tenant in line with storage. The data encryption key and the keys are read
// one after the other, so a replacement of the DEK in between shows as keys that the DEK in hand cannot open: reading
// both again, once, is what makes the replacement invisible.
func (s *JWTSigner) refreshKeyring(ctx context.Context, domain string) error {
	err := s.refreshKeyringOnce(ctx, domain)
	if errors.Is(err, errDecryptKey) {
		err = s.refreshKeyringOnce(ctx, domain)
	}
	return err
}

func (s *JWTSigner) refreshKeyringOnce(ctx context.Context, domain string) error {
	tenantModel, err := s.storage.ResolveTenantByDomain(ctx, domain)
	if err != nil {
		return fmt.Errorf("refresh keys: resolve tenant %s: %w", domain, err)
	}
	active, err := s.storage.GetActiveSigningKeys(ctx, tenantModel.ID)
	if err != nil {
		return fmt.Errorf("refresh keys: load the signing keys of %s: %w", domain, err)
	}
	verification, err := s.storage.GetActiveVerificationKeys(ctx, tenantModel.ID)
	if err != nil {
		return fmt.Errorf("refresh keys: load the verification keys of %s: %w", domain, err)
	}
	if s.keyringMatches(domain, active, verification) {
		return nil
	}
	dek, err := s.tenantDEK(ctx, tenantModel.ID)
	if err != nil {
		return err
	}
	built, publics, err := s.assembleKeyring(dek.key, active, verification)
	if err != nil {
		return fmt.Errorf("refresh keys of %s: %w", domain, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	keyring, ok := s.keyrings[domain]
	if !ok {
		return nil
	}
	for _, jwk := range keyring.JWKS {
		if kid, _ := jwk["kid"].(string); kid != "" {
			if _, kept := publics[kid]; !kept {
				delete(s.flatPublicKeys, kid)
			}
		}
	}
	// The keyring keeps its identity: signers hold the pointer.
	keyring.ActiveKids, keyring.Keys, keyring.JWKS = built.ActiveKids, built.Keys, built.JWKS
	for kid, public := range publics {
		s.flatPublicKeys[kid] = public
	}
	return nil
}

// keyringMatches reports whether the cached keyring of a tenant holds exactly what storage says: the same keys that sign
// and the same published keys. Nothing is decrypted or parsed when it does.
func (s *JWTSigner) keyringMatches(domain string, active, verification []model.SigningKey) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keyring, ok := s.keyrings[domain]
	if !ok {
		return true
	}
	if len(keyring.ActiveKids) != len(active) {
		return false
	}
	want := map[string]struct{}{}
	for _, k := range active {
		if keyring.ActiveKids[model.SignatureAlgorithm(k.Algorithm)] != k.Kid {
			return false
		}
		want[k.Kid] = struct{}{}
	}
	for _, k := range verification {
		want[k.Kid] = struct{}{}
	}
	have := map[string]struct{}{}
	for _, jwk := range keyring.JWKS {
		if kid, _ := jwk["kid"].(string); kid != "" {
			have[kid] = struct{}{}
		}
	}
	if len(want) != len(have) {
		return false
	}
	for kid := range want {
		if _, ok := have[kid]; !ok {
			return false
		}
	}
	return true
}

// auditKeysStaged publishes the next keys of a tenant, in the log of that tenant: the key ids and algorithms are public
// (they are in the JWKS), and no key material is recorded.
func (s *JWTSigner) auditKeysStaged(ctx context.Context, tenant *model.Tenant, keys []model.SigningKey, activatesAt time.Time) {
	kids := make([]string, 0, len(keys))
	for _, k := range keys {
		kids = append(kids, k.Kid)
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID:     tenant.ID,
		TenantDomain: tenant.Domain,
		Type:         model.SigningKeyStagedEvent,
		Outcome:      model.AuditOutcomeSuccess,
		Severity:     model.AuditSeverityNotice,
		Actor:        port.AuditActor{Kind: model.AuditActorSystem, ID: "key-maintenance"},
		Details:      map[string]string{"kids": strings.Join(kids, ","), "activates_at": activatesAt.UTC().Format(time.RFC3339)},
	})
}

// auditKeyCount publishes keys that started signing or were retired. Storage does both for every tenant at once and
// reports a count, so the event is one for the whole server and goes to the log of the administrative tenant.
func (s *JWTSigner) auditKeyCount(ctx context.Context, kind model.AuditEventType, count int64) {
	if count == 0 || s.event == nil {
		return
	}
	admin, err := s.storage.ResolveTenantByDomain(ctx, s.adminDomain)
	if err != nil {
		return
	}
	port.PublishAudit(ctx, s.event, port.AuditEvent{
		TenantID:     admin.ID,
		TenantDomain: admin.Domain,
		Type:         kind,
		Outcome:      model.AuditOutcomeSuccess,
		Severity:     model.AuditSeverityNotice,
		Actor:        port.AuditActor{Kind: model.AuditActorSystem, ID: "key-maintenance"},
		Details:      map[string]string{"keys": strconv.FormatInt(count, 10)},
	})
}
