package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// What a request may name as its host, and what a tenant may be saved as, are one definition. These tests pin it.

func TestNormalizeHost(t *testing.T) {
	tests := map[string]string{
		"id.example.com":       "id.example.com",
		"  ID.Example.COM  ":   "id.example.com",
		"id.example.com.":      "id.example.com",
		"ID.EXAMPLE.COM.:8443": "id.example.com:8443",
		"localhost:8100":       "localhost:8100",
		"Localhost:8100":       "localhost:8100",
		"":                     "",
		"id.example.com:443":   "id.example.com:443", // a port is part of the name of a tenant, the default one included
		"id.example.com..":     "id.example.com.",    // only the one dot of an absolute name; the rest is refused later
	}
	for in, want := range tests {
		assert.Equal(t, want, NormalizeHost(in), in)
	}
}

func TestHostProblem_Accepts(t *testing.T) {
	for _, h := range []string{
		"id.example.com", "a-b.example.co.uk", "localhost", "localhost:8100", "127.0.0.1:9000", "id.example.com:8443",
		"xn--bcher-kva.example", strings.Repeat("a", 63) + ".example.com",
	} {
		assert.Empty(t, HostProblem(h), h)
	}
}

// An IPv6 literal is not a tenant domain. The Host header writes one in brackets, which is not accepted either, and the
// bare form cannot be told from a port. A tenant is reached by a name or by an IPv4 address.
func TestHostProblem_IPv6IsNotATenantDomain(t *testing.T) {
	for _, h := range []string{"[::1]:8100", "[::1]", "::1", "2001:db8::1"} {
		assert.NotEmpty(t, HostProblem(h), h)
	}
}

func TestHostProblem_Refuses(t *testing.T) {
	tests := map[string]string{
		"empty":                              "",
		"scheme":                             "https://id.example.com",
		"path":                               "id.example.com/login",
		"credentials":                        "user@id.example.com",
		"space":                              "id example.com",
		"tab":                                "id.example.com\t",
		"newline":                            "id.example.com\nx",
		"query":                              "id.example.com?x=1",
		"fragment":                           "id.example.com#x",
		"backslash":                          "id.example.com\\x",
		"a list, as a proxy chain writes it": "id.example.com,evil.example",
		"a semicolon":                        "id.example.com;x",
		"single label":                       "intranet",
		"leading hyphen":                     "-id.example.com",
		"trailing hyphen":                    "id-.example.com",
		"underscore":                         "i_d.example.com",
		"empty label":                        "id..example.com",
		"leftover dot":                       "id.example.com.",
		"port zero":                          "id.example.com:0",
		"port too large":                     "id.example.com:70000",
		"port not numeric":                   "id.example.com:http",
		"empty port":                         "id.example.com:",
		"too long":                           strings.Repeat("a", 250) + ".com",
		"label too long":                     strings.Repeat("a", 64) + ".example.com",
		"non-ascii":                          "b\u00fccher.example",
		"control character":                  "id.example.com\x00",
	}
	for name, host := range tests {
		t.Run(name, func(t *testing.T) {
			assert.NotEmpty(t, HostProblem(host), host)
		})
	}
}

// A host that was normalised first is what is checked, so the usual spellings of one name are accepted as one name.
func TestHostProblem_AfterNormalisation(t *testing.T) {
	for _, raw := range []string{"ID.Example.COM", "id.example.com.", "  id.example.com ", "Id.Example.Com.:8443"} {
		assert.Empty(t, HostProblem(NormalizeHost(raw)), raw)
	}
}

func TestMaxHostLength(t *testing.T) {
	label := strings.Repeat("a", 63)
	atLimit := strings.Join([]string{label, label, label, strings.Repeat("a", 253-3*64)}, ".")
	assert.Len(t, atLimit, 253)
	assert.Empty(t, HostProblem(atLimit))
	assert.NotEmpty(t, HostProblem(atLimit+"a"))
}
