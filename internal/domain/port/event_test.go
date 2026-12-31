package port

import (
	"context"
	"testing"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type captureEvent struct{ got []AuditEvent }

func (c *captureEvent) Publish(_ context.Context, e AuditEvent) error {
	c.got = append(c.got, e)
	return nil
}

func TestPublishAudit_FillsInTheIdAndTheSourceOfTheContext(t *testing.T) {
	sink := &captureEvent{}
	ctx := WithRequestSource(context.Background(), RequestSource{IP: "198.51.100.4", UserAgent: "agent", RequestID: "r1"})

	PublishAudit(ctx, sink, AuditEvent{Type: model.SignOnEvent})

	require.Len(t, sink.got, 1)
	assert.NotEqual(t, uuid.Nil, sink.got[0].EventID)
	assert.Equal(t, RequestSource{IP: "198.51.100.4", UserAgent: "agent", RequestID: "r1"}, sink.got[0].Source)
}

func TestPublishAudit_KeepsASourceThatWasSet(t *testing.T) {
	sink := &captureEvent{}
	ctx := WithRequestSource(context.Background(), RequestSource{IP: "198.51.100.4"})

	PublishAudit(ctx, sink, AuditEvent{Type: model.SignOnEvent, Source: RequestSource{IP: "192.0.2.1"}})

	assert.Equal(t, "192.0.2.1", sink.got[0].Source.IP)
}

func TestPublishAudit_WithoutASinkDoesNothing(t *testing.T) {
	assert.NotPanics(t, func() { PublishAudit(context.Background(), nil, AuditEvent{}) })
}

func TestAuditEvent_SanitizedCleansWhatIsStoredAndDoesNotChangeTheOriginal(t *testing.T) {
	original := AuditEvent{
		Reason:  "bad\npassword",
		Details: map[string]string{"limit": "login", "refresh_token": "secret"},
		Changes: []model.AttributeChange{{Attribute: "password", Old: "a", New: "b"}, {Attribute: "email", Old: "a", New: "b"}},
		Source:  RequestSource{UserAgent: "ua\r\nX-Forged: 1"},
	}

	clean := original.Sanitized()

	assert.Equal(t, "badpassword", clean.Reason)
	assert.Equal(t, map[string]string{"limit": "login"}, clean.Details)
	assert.Equal(t, "uaX-Forged: 1", clean.Source.UserAgent)
	require.Len(t, clean.Changes, 2)
	assert.True(t, clean.Changes[0].Redacted)
	assert.Empty(t, clean.Changes[0].New)
	assert.Equal(t, "b", clean.Changes[1].New)
	assert.Contains(t, original.Details, "refresh_token", "the original is not changed")
}
