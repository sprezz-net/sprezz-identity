package model

import (
	"net"
	"regexp"
	"strings"
)

// MaxHostLength is the longest host name a DNS name can have.
const MaxHostLength = 253

// hostLabel is one DNS label: letters, digits and inner hyphens.
var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeHost brings the host of a request, or the domain of a tenant, to the one form that is stored: trimmed,
// lower-case, and without the dot that makes a name absolute ("id.example.com." is "id.example.com"). A port is kept,
// because a tenant on a port of its own (local development) is a different tenant from the same name without one.
func NormalizeHost(raw string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	host, port, hasPort := strings.Cut(host, ":")
	host = strings.TrimSuffix(host, ".")
	if hasPort {
		return host + ":" + port
	}
	return host
}

// HostProblem says why a host name cannot be the domain of a tenant, in words for a person, or returns an empty string
// when it can. It takes a normalised host (see NormalizeHost): a name with a scheme, a path, credentials, a space, a list
// (a comma) or a bad port is refused, and so is a name with a label that is not a DNS label.
//
// A tenant domain has to pass it when it is saved, and a request host has to pass it before the tenant is looked up, so
// that what can be requested and what can be stored are one definition.
func HostProblem(host string) string {
	switch {
	case host == "":
		return "a domain is required"
	case len(host) > MaxHostLength:
		return "the domain must be at most 253 characters"
	case strings.ContainsAny(host, "/@ ?#\\,;\t\r\n"):
		return "enter only a host name, without scheme, path or credentials"
	}

	name, portPart, hasPort := strings.Cut(host, ":")
	if hasPort && !validPort(portPart) {
		return "the port must be a number between 1 and 65535"
	}
	if name == "localhost" || net.ParseIP(name) != nil {
		return ""
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "enter a fully qualified domain name, for example id.example.com"
	}
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return "the domain contains characters that are not allowed"
		}
	}
	return ""
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}
