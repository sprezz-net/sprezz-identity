package service

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// WithEvent gives the service the place where the events of the changes it makes are published. Without one nothing is.
func (s *IdentityProviderService) WithEvent(e port.Event) *IdentityProviderService {
	s.event = e
	return s
}

// idpStrictAttributes are what decides who can sign in and what a sign-in is worth: whether the provider is on, where a login is sent
// and whose claims are believed (the endpoint, the issuer, the client and its secret), which email domains it is chosen for, whether an
// account is made for a claim of it or its email is taken as verified, and the levels it vouches for. A change of any of them is how a
// takeover of the sign-in goes, so it is written in the transaction with its event.
var idpStrictAttributes = []string{
	"enabled", "discovery_endpoint", "issuer", "authentication_method", "client_id", "client_credentials", "domain_aliases",
	"auto_provision_user", "auto_verify_email", "aal", "ial", "acr_values", "acr_to_tuple", "amr_to_aal", "pkce_enabled",
}

func idpChange(kind model.AuditEventType, tenant *model.Tenant, actor port.AdminActor, p model.IdentityProvider) adminChange {
	return adminChange{
		kind: kind, tenant: tenant, actor: actor,
		target:  port.AuditTarget{Kind: "identity_provider", ID: p.ID.String()},
		details: map[string]string{"alias": p.Alias, "name": p.Name, "type": p.IDPType, "system": flag(p.IsSystem)},
	}
}

func mapText[V any](m map[string]V) string {
	parts := make([]string, 0, len(m))
	for k, v := range m {
		parts = append(parts, fmt.Sprintf("%s=%v", k, v))
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// idpChanges lists what differs between two versions of a provider, with the values an administrator sees. The client secret is never
// among the values: the change says that the credentials changed (`client_credentials`), and a reader cannot tell what they changed to.
func idpChanges(before, after model.IdentityProvider) []model.AttributeChange {
	b, a := before.Config, after.Config
	changes := changedAttributes(
		[3]string{"name", before.Name, after.Name},
		[3]string{"enabled", flag(before.Enabled), flag(after.Enabled)},
		[3]string{"issuer", before.Issuer, after.Issuer},
		[3]string{"discovery_endpoint", b.DiscoveryEndpoint, a.DiscoveryEndpoint},
		[3]string{"authentication_method", b.AuthenticationMethod, a.AuthenticationMethod},
		[3]string{"pkce_enabled", flag(b.PkceEnabled), flag(a.PkceEnabled)},
		[3]string{"par_enabled", flag(b.ParEnabled), flag(a.ParEnabled)},
		[3]string{"slo_enabled", flag(b.SLOEnabled), flag(a.SLOEnabled)},
		[3]string{"client_id", b.ClientID, a.ClientID},
		[3]string{"scopes", strings.Join(b.Scopes, " "), strings.Join(a.Scopes, " ")},
		[3]string{"user_identifier_claim", b.UserIdentifierClaim, a.UserIdentifierClaim},
		[3]string{"domain_aliases", strings.Join(b.DomainAliases, " "), strings.Join(a.DomainAliases, " ")},
		[3]string{"auto_provision_user", flag(b.AutoProvisionUser), flag(a.AutoProvisionUser)},
		[3]string{"auto_verify_email", flag(b.AutoVerifyEmail), flag(a.AutoVerifyEmail)},
		[3]string{"aal", fmt.Sprint(b.AAL), fmt.Sprint(a.AAL)},
		[3]string{"ial", fmt.Sprint(b.IAL), fmt.Sprint(a.IAL)},
		[3]string{"acr_values", strings.Join(b.ACRValues, " "), strings.Join(a.ACRValues, " ")},
		[3]string{"acr_to_tuple", mapText(b.AcrToTuple), mapText(a.AcrToTuple)},
		[3]string{"amr_to_aal", mapText(b.AmrToAAL), mapText(a.AmrToAAL)},
		[3]string{"username_field", b.UsernameField, a.UsernameField},
		[3]string{"max_failed_verification_count", fmt.Sprint(b.MaxFailedVerificationCount), fmt.Sprint(a.MaxFailedVerificationCount)},
		[3]string{"password_blocked_time", fmt.Sprint(b.PasswordBlockedTime), fmt.Sprint(a.PasswordBlockedTime)},
		[3]string{"allow_decoupling", flag(b.AllowDecoupling), flag(a.AllowDecoupling)},
	)
	if b.ClientSecret != a.ClientSecret {
		// Only that it changed, and the attribute is named so that its values are dropped by the sanitizer even if this one were not.
		changes = append(changes, model.AttributeChange{Attribute: "client_credentials", Redacted: true})
	}
	return changes
}

// recordProvider saves a provider and records the change, in the transaction with it when it is one of the strict ones. write is given
// the service working on the storage to write to, so that what it writes joins the transaction.
func (s *IdentityProviderService) recordProvider(ctx context.Context, change adminChange, strict bool, write func(*IdentityProviderService) error) error {
	if strict {
		return inAdminTransaction(ctx, s.storage, s.event, change, func(tx port.Storage, txAdmin port.AdminStorage) error {
			return write(s.withStorage(tx, txAdmin))
		})
	}
	if err := write(s); err != nil {
		return err
	}
	publishAdminChange(ctx, s.event, change)
	return nil
}
