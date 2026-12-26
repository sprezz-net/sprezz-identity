package service

import (
	"regexp"
	"slices"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

const (
	maxTenantNameLength   = 100
	maxScopesPerTenant    = 100
	maxAudiencesPerTenant = 100
)

// scopeToken follows RFC 6749: printable ASCII without space, quote or backslash.
var scopeToken = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

// mandatoryScope is required by OpenID Connect, so a tenant can never stop offering it.
const mandatoryScope = "openid"

// normalizeDomain brings the domain of a tenant to the form a request host is brought to before the tenant is looked
// up (model.NormalizeHost), so the two always meet.
func normalizeDomain(raw string) string {
	return model.NormalizeHost(raw)
}

// validateDomain checks a canonical host name with an optional port. Schemes, paths and credentials are refused,
// because the value is used as the host of every URL the tenant issues. The rules are model.HostProblem, which the
// request path applies to every host it is asked about.
func validateDomain(domain string, verr *port.ValidationError) {
	if problem := model.HostProblem(domain); problem != "" {
		verr.Add("domain", problem)
	}
}

func validateTenantName(name string, verr *port.ValidationError) {
	switch {
	case name == "":
		verr.Add("name", "a name is required")
	case len(name) > maxTenantNameLength:
		verr.Add("name", "the name must be at most 100 characters")
	}
}

// validateTenantScopes keeps the scope list well formed. The openid scope is mandatory.
func validateTenantScopes(scopes []string, verr *port.ValidationError) {
	if len(scopes) > maxScopesPerTenant {
		verr.Add("predefined_scopes", "at most 100 scopes are allowed")
		return
	}
	for _, scope := range scopes {
		if !scopeToken.MatchString(scope) {
			verr.Add("predefined_scopes", scope+" is not a valid scope name")
			return
		}
	}
	if !slices.Contains(scopes, mandatoryScope) {
		verr.Add("predefined_scopes", "the openid scope is required")
	}
}

// validateTenantAudiences requires every audience to be an absolute URI without a fragment.
func validateTenantAudiences(audiences []string, verr *port.ValidationError) {
	if len(audiences) > maxAudiencesPerTenant {
		verr.Add("predefined_audiences", "at most 100 audiences are allowed")
		return
	}
	for _, aud := range audiences {
		if msg := checkAudience(aud); msg != "" {
			verr.Add("predefined_audiences", aud+": "+msg)
			return
		}
	}
}

func checkAudience(aud string) string {
	if strings.Contains(aud, "#") {
		return "must not contain a fragment"
	}
	if strings.ContainsAny(aud, "*") {
		return "wildcards are not allowed"
	}
	if msg := checkURI(aud, true); msg != "" {
		return msg
	}
	return ""
}
