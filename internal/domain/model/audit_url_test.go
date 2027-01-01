package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSanitizeAuditURL_KeepsSchemeHostAndPathOnly(t *testing.T) {
	tests := map[string]string{
		"https://app.example.com/cb":                       "https://app.example.com/cb",
		"https://app.example.com/cb?code=abc&state=xyz":    "https://app.example.com/cb",
		"https://app.example.com/cb#access_token=secret":   "https://app.example.com/cb",
		"https://app.example.com/cb?code=abc#frag":         "https://app.example.com/cb",
		"https://user:hunter2@app.example.com:8443/cb?x=1": "https://app.example.com:8443/cb",
		"http://localhost:3000/callback":                   "http://localhost:3000/callback",
		"https://app.example.com":                          "https://app.example.com",
	}
	for in, want := range tests {
		assert.Equal(t, want, SanitizeAuditURL(in), in)
	}
}

// What cannot be read as a URL is cut at the query or fragment all the same, because a code may follow either.
func TestSanitizeAuditURL_AValueThatIsNotAURLIsStillCutAtTheQuery(t *testing.T) {
	assert.Equal(t, "myapp:/cb", SanitizeAuditURL("myapp:/cb?code=abc"))
	assert.Equal(t, "junk", SanitizeAuditURL("junk#frag"))
	assert.Equal(t, "", SanitizeAuditURL(""))
	assert.NotContains(t, SanitizeAuditURL("://bad?code=abc"), "abc")
}

func TestSanitizeAuditURL_IsBoundedAndHasNoControlCharacters(t *testing.T) {
	long := "https://app.example.com/" + strings.Repeat("a", 5000)
	assert.LessOrEqual(t, len(SanitizeAuditURL(long)), MaxAuditValueLength)
	assert.NotContains(t, SanitizeAuditURL("https://app.example.com/a\r\nX-Forged: 1"), "\n")
}

func TestSanitizeAuditURL_AJWTInTheHostOrPathIsRedacted(t *testing.T) {
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
	assert.Equal(t, "[redacted]", SanitizeAuditURL(jwt))
}

func TestAuditEventTypes_TheRedirectRefusalIsNoisy(t *testing.T) {
	assert.True(t, RedirectURIRejectedEvent.Noisy(), "anyone can send a junk redirect_uri as often as they like")
	assert.Equal(t, AuditRetentionNoisy, RedirectURIRejectedEvent.RetentionClass())
}
