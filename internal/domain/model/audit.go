package model

import (
	"net/url"
	"strings"
	"time"
	"unicode"
)

// AuditOutcome is how what was attempted ended.
type AuditOutcome string

const (
	AuditOutcomeSuccess AuditOutcome = "success"
	AuditOutcomeFailure AuditOutcome = "failure"
	// AuditOutcomeDenied is a refusal by a rule: a limit, a policy, a lockout.
	AuditOutcomeDenied AuditOutcome = "denied"
)

// AuditSeverity is how much attention an event asks for.
type AuditSeverity string

const (
	AuditSeverityInfo     AuditSeverity = "info"
	AuditSeverityNotice   AuditSeverity = "notice"
	AuditSeverityWarning  AuditSeverity = "warning"
	AuditSeverityCritical AuditSeverity = "critical"
)

// AuditActorKind is who did it.
type AuditActorKind string

const (
	AuditActorUser   AuditActorKind = "user"
	AuditActorAdmin  AuditActorKind = "admin"
	AuditActorClient AuditActorKind = "client"
	AuditActorSystem AuditActorKind = "system"
	// AuditActorAnonymous is a caller that is not known: a failed sign-on, a refused request.
	AuditActorAnonymous AuditActorKind = "anonymous"
)

// AttributeChange is one attribute that an event changed, with the value before and after. The values of an attribute
// that holds a secret are never kept: only the fact that it changed.
type AttributeChange struct {
	Attribute string `json:"attribute"`
	Old       string `json:"old,omitempty"`
	New       string `json:"new,omitempty"`
	// Redacted is true when the values were dropped because the attribute is sensitive.
	Redacted bool `json:"redacted,omitempty"`
}

const (
	// MinAuditRetention is the shortest time any class of events may be kept. A shorter one is refused when the
	// configuration is read: evidence that is gone before anybody looks for it is worth nothing.
	MinAuditRetention = 30 * 24 * time.Hour
	// MaxAuditValueLength is the longest value an event keeps. What is longer is cut: a field that the network controls
	// must not be able to make a record large.
	MaxAuditValueLength = 256
	// MaxAuditDetails is the most detail entries an event keeps.
	MaxAuditDetails = 32
	// MaxAuditChanges is the most attribute changes an event keeps.
	MaxAuditChanges = 32
	auditRedacted   = "[redacted]"
)

// sensitiveAttributeFragments mark an attribute whose values are never recorded.
var sensitiveAttributeFragments = []string{"password", "passwd", "secret", "mfa", "totp", "recovery", "credential", "private"}

// deniedDetailFragments are parts of a key that mark a value that must never be logged.
var deniedDetailFragments = []string{"password", "passwd", "secret", "authorization", "cookie", "verifier", "private", "credential"}

// deniedDetailKeys are keys that are credentials or carry one, whole.
var deniedDetailKeys = map[string]struct{}{
	"token": {}, "access_token": {}, "refresh_token": {}, "id_token": {}, "code": {}, "proof": {}, "dpop": {},
	"assertion": {}, "request_uri": {}, "key": {}, "dek": {}, "state": {}, "nonce": {},
}

// IsSensitiveAttribute reports whether the values of the attribute must not be recorded.
func IsSensitiveAttribute(name string) bool {
	return containsAny(strings.ToLower(name), sensitiveAttributeFragments)
}

// IsDeniedAuditKey reports whether a detail with this key is dropped from every event.
func IsDeniedAuditKey(key string) bool {
	lower := strings.ToLower(key)
	if _, ok := deniedDetailKeys[lower]; ok {
		return true
	}
	return containsAny(lower, deniedDetailFragments)
}

func containsAny(s string, fragments []string) bool {
	for _, fragment := range fragments {
		if strings.Contains(s, fragment) {
			return true
		}
	}
	return false
}

// SanitizeAuditText makes a value safe to keep: a value that looks like a token is replaced, control characters (which
// could forge a line in a log) are removed, and the length is limited.
func SanitizeAuditText(value string) string {
	if looksLikeToken(value) {
		return auditRedacted
	}
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	if len(cleaned) > MaxAuditValueLength {
		cleaned = strings.ToValidUTF8(cleaned[:MaxAuditValueLength], "")
	}
	return cleaned
}

// looksLikeToken recognises a JWT (the form of every token this server issues, and of a DPoP proof) by its shape.
func looksLikeToken(value string) bool {
	return strings.HasPrefix(value, "eyJ") && strings.Count(value, ".") >= 2
}

// SanitizeAuditDetails drops the entries that must never be logged and cleans the rest. The input is not changed.
func SanitizeAuditDetails(details map[string]string) map[string]string {
	cleaned := make(map[string]string, len(details))
	for key, value := range details {
		if len(cleaned) >= MaxAuditDetails {
			break
		}
		if IsDeniedAuditKey(key) {
			continue
		}
		cleaned[SanitizeAuditText(key)] = SanitizeAuditText(value)
	}
	return cleaned
}

// Sanitized returns the change as it may be recorded.
func (c AttributeChange) Sanitized() AttributeChange {
	attribute := SanitizeAuditText(c.Attribute)
	if c.Redacted || IsSensitiveAttribute(c.Attribute) {
		return AttributeChange{Attribute: attribute, Redacted: true}
	}
	return AttributeChange{Attribute: attribute, Old: SanitizeAuditText(c.Old), New: SanitizeAuditText(c.New)}
}

// SanitizeAuditURL makes a URL safe to keep in an event: scheme, host and path only. The query and the fragment are cut
// because they are where a code, a state or a token goes, and what is left is cleaned like any other value. A value that is
// not a URL is cleaned and cut as text, with no attempt to read it.
func SanitizeAuditURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		return SanitizeAuditText(raw)
	}
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return SanitizeAuditText(clean.String())
}
