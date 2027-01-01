package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditEventTypes_EveryNameEndsInEventAndIsUnique(t *testing.T) {
	seen := map[AuditEventType]bool{}
	for _, kind := range AllAuditEventTypes() {
		assert.True(t, strings.HasSuffix(string(kind), "Event"), "%s must end in Event", kind)
		assert.False(t, seen[kind], "%s is registered twice", kind)
		seen[kind] = true
	}
}

func TestAuditEventTypes_TheEventsThatWereAskedForExist(t *testing.T) {
	for _, kind := range []AuditEventType{
		SignOnEvent, SignOffEvent, ChangeProfileAttributeEvent, RequestAuthorizationCodeEvent,
		SignOnFailedEvent, AccountLockedEvent, RateLimitExceededEvent, ClientAuthenticationFailedEvent,
		PublicClientWithoutPKCEEvent, DPoPProofRejectedEvent, SigningKeyActivatedEvent,
	} {
		assert.Contains(t, AllAuditEventTypes(), kind)
	}
}

func TestAuditEventTypes_OnlyWhatAnAttackerCanRepeatIsNoisy(t *testing.T) {
	assert.True(t, RateLimitExceededEvent.Noisy())
	assert.True(t, ClientAuthenticationFailedEvent.Noisy())
	assert.False(t, AccountLockedEvent.Noisy(), "a lockout is written before the caller goes on")
	assert.False(t, SigningKeyActivatedEvent.Noisy())
	assert.False(t, TenantDeletedEvent.Noisy())
}

func TestSanitizeAuditText(t *testing.T) {
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
	assert.Equal(t, "[redacted]", SanitizeAuditText(jwt), "a whole token is never kept")
	assert.Equal(t, "ab", SanitizeAuditText("a\nb"), "a newline cannot forge a line of a log")
	assert.Equal(t, "ab", SanitizeAuditText("a\x00\r\nb"))
	assert.Len(t, SanitizeAuditText(strings.Repeat("x", 10_000)), MaxAuditValueLength)
	assert.Equal(t, "plain value", SanitizeAuditText("plain value"))
}

func TestSanitizeAuditDetails_DropsWhatNamesACredential(t *testing.T) {
	cleaned := SanitizeAuditDetails(map[string]string{
		"limit": "login", "password": "x", "client_secret": "x", "Authorization": "Bearer x", "refresh_token": "x",
		"code": "x", "request_uri": "urn:x", "code_verifier": "x", "cookie": "x", "state": "x", "dpop": "x",
	})
	assert.Equal(t, map[string]string{"limit": "login"}, cleaned)
}

func TestSanitizeAuditDetails_IsBoundedAndDoesNotChangeTheInput(t *testing.T) {
	in := map[string]string{}
	for i := 0; i < 100; i++ {
		in[strings.Repeat("k", i+1)] = "v"
	}
	out := SanitizeAuditDetails(in)
	assert.LessOrEqual(t, len(out), MaxAuditDetails)
	assert.Len(t, in, 100)
}

func TestAttributeChange_ValuesOfASensitiveAttributeAreNeverKept(t *testing.T) {
	for _, name := range []string{"password", "Password_Hash", "client_secret", "mfa_seed", "totp", "recovery_codes"} {
		got := AttributeChange{Attribute: name, Old: "old-value", New: "new-value"}.Sanitized()
		require.True(t, got.Redacted, name)
		assert.Empty(t, got.Old, name)
		assert.Empty(t, got.New, name)
	}
}

func TestAttributeChange_OrdinaryAttributesKeepOldAndNew(t *testing.T) {
	got := AttributeChange{Attribute: "email", Old: "a@example.com", New: "b@example.com"}.Sanitized()
	assert.Equal(t, AttributeChange{Attribute: "email", Old: "a@example.com", New: "b@example.com"}, got)
}

func TestAttributeChange_ATokenInAValueIsRedacted(t *testing.T) {
	got := AttributeChange{Attribute: "note", New: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"}.Sanitized()
	assert.Equal(t, "[redacted]", got.New)
}

func TestAuditEventTypes_TheRetentionClassFollowsTheNoisyEvents(t *testing.T) {
	for _, kind := range AllAuditEventTypes() {
		expected := AuditRetentionStandard
		if kind.Noisy() {
			expected = AuditRetentionNoisy
		}
		assert.Equal(t, expected, kind.RetentionClass(), kind)
	}
	assert.Equal(t, []AuditRetentionClass{AuditRetentionStandard, AuditRetentionNoisy}, AuditRetentionClasses())
}

// The migration that creates the partitions and copies old rows names the noisy events itself, in SQL. Nothing but this
// test would notice the lists drifting apart, and an event in the wrong class is kept for the wrong time.
func TestAuditEventTypes_TheNoisyClassIsTheOneTheDatabaseKnows(t *testing.T) {
	noisy := 0
	for _, kind := range AllAuditEventTypes() {
		if kind.Noisy() {
			noisy++
		}
	}
	assert.Equal(t, 20, noisy, "a new noisy event type is kept for the noisy time from its first row: check the migrations that list them")
}

func TestMinAuditRetentionIsAMonth(t *testing.T) {
	assert.Equal(t, 30*24, int(MinAuditRetention.Hours()))
}

// A hand-off event is never stored, so it must never be one that also has a retention class of its own: the two cannot both be
// true of an event, and a rollup is the event that the trail keeps.
func TestAuditEventTypes_AHandOffEventIsNeverStoredAndItsRollupIs(t *testing.T) {
	for _, kind := range AllAuditEventTypes() {
		if kind.HandOff() {
			assert.False(t, kind.Noisy(), "%s is not stored, so it has no class", kind)
			assert.True(t, strings.HasSuffix(string(kind), "CalledEvent"), "%s: a hand-off is named for what was called", kind)
		}
	}
	assert.True(t, IntrospectTokenCalledEvent.HandOff())
	assert.True(t, UserInfoRequestCalledEvent.HandOff())
	assert.False(t, IntrospectTokenRollupEvent.HandOff(), "the rollup is the event of the trail")
	assert.True(t, IntrospectTokenRollupEvent.Noisy())
	assert.True(t, UserInfoRequestRollupEvent.Noisy())
}
