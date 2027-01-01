package port

import (
	"testing"

	"sprezz-identity/internal/domain/model"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

// An actor that does not say who acts is refused: an action with no actor cannot be recorded, and is not recorded as anonymous.
func TestAdminActor_AnActorThatDoesNotSayWhoActsIsRefused(t *testing.T) {
	tenant, profile := uuid.New(), uuid.New()
	tests := []struct {
		name  string
		actor AdminActor
		ok    bool
	}{
		{"a person in the console", UserActor(tenant, profile, "admin-sso"), true},
		{"a client with a token", ClientActor(tenant, "deploy-pipeline"), true},
		{"nobody", AdminActor{}, false},
		{"no id", AdminActor{Kind: model.AuditActorUser, TenantID: tenant}, false},
		{"no tenant", AdminActor{Kind: model.AuditActorUser, ID: profile.String()}, false},
		{"anonymous cannot act", AdminActor{Kind: model.AuditActorAnonymous, ID: "x", TenantID: tenant}, false},
		{"the system is not an administrator", AdminActor{Kind: model.AuditActorSystem, ID: "x", TenantID: tenant}, false},
		{"no kind", AdminActor{ID: profile.String(), TenantID: tenant}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.actor.Validate()

			if tt.ok {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrActorRequired)
			}
		})
	}
}

// The rule "you cannot do this to your own account" is about a person. A client has no account of its own to protect.
func TestAdminActor_OnlyAPersonIsTheOwnerOfAnAccount(t *testing.T) {
	tenant, profile := uuid.New(), uuid.New()

	assert.True(t, UserActor(tenant, profile, "").IsUser(profile))
	assert.False(t, UserActor(tenant, profile, "").IsUser(uuid.New()))
	assert.False(t, ClientActor(tenant, profile.String()).IsUser(profile), "a client whose id happens to equal a profile id is not that user")
}

func TestAdminActor_AnEventRecordsTheKindAndTheIDAndNotTheTenantOrTheProvider(t *testing.T) {
	actor := UserActor(uuid.New(), uuid.New(), "admin-sso")

	got := actor.AuditActor()

	assert.Equal(t, model.AuditActorUser, got.Kind)
	assert.Equal(t, actor.ID, got.ID)
}

func TestAdminActor_ClientsAndUsersAreMadeWithTheRightKind(t *testing.T) {
	tenant := uuid.New()

	assert.Equal(t, model.AuditActorClient, ClientActor(tenant, "ci").Kind)
	assert.Empty(t, ClientActor(tenant, "ci").Via, "a client did not sign in through a provider")
	assert.Equal(t, model.AuditActorUser, UserActor(tenant, uuid.New(), "local").Kind)
	assert.Equal(t, "local", UserActor(tenant, uuid.New(), "local").Via)
}
