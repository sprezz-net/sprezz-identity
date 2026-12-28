package service

import (
	"context"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowSignupFor makes the tenant one that is active and has open registration, which is what the sign-up page needs.
func allowSignupFor(storage *portmock.StorageMock, tenantID uuid.UUID) {
	storage.ResolveTenantByUUIDMock.Optional().Set(func(ctx context.Context, id uuid.UUID) (*model.Tenant, error) {
		return &model.Tenant{ID: id, Domain: "test.com", IsActive: true, Config: model.TenantConfig{AllowSignup: id == tenantID}}, nil
	})
}

func TestUserRegistrationService_GetSignupContext_WithSession(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)

	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewUserRegistrationService(storage, nil, nil, clock)

	tenantID := uuid.New()
	allowSignupFor(storage, tenantID)
	sessionUUID := uuid.New()
	partitionID := int64(42)

	storage.GetInteractionSessionMock.Expect(minimock.AnyContext, tenantID, sessionUUID).Return(&model.InteractionSession{
		ID:          sessionUUID,
		PartitionID: partitionID,
		ClientID:    "test-client",
	}, nil)

	storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, partitionID, model.UsernamePasswordIDPType).Return([]model.IdentityProvider{
		{
			ID:          uuid.New(),
			IDPType:     model.UsernamePasswordIDPType,
			PartitionID: partitionID,
			Enabled:     true,
			Alias:       "local-login",
		},
	}, nil)

	cmd := port.GetSignupContextCommand{
		TenantID:       tenantID,
		InteractionID:  sessionUUID.String(),
		ConsumeSession: false,
	}

	resp, err := svc.GetSignupContext(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.Provider == nil {
		t.Fatal("expected provider to be returned")
	}
	if resp.Provider.Alias != "local-login" {
		t.Errorf("expected provider alias 'local-login', got %s", resp.Provider.Alias)
	}
}

func TestUserRegistrationService_GetSignupContext_DirectAccessFallback(t *testing.T) {
	ctrl := minimock.NewController(t)

	storage := portmock.NewStorageMock(ctrl)
	now := time.Now()
	clock := portmock.NewMockClock(now)

	svc := NewUserRegistrationService(storage, nil, nil, clock)

	tenantID := uuid.New()
	defaultPartID := int64(100)

	// Direct access (empty interactionID) triggers ResolveTenantByUUID lookup
	storage.ResolveTenantByUUIDMock.Expect(minimock.AnyContext, tenantID).Return(&model.Tenant{
		ID:               tenantID,
		DefaultPartition: &defaultPartID,
		IsActive:         true,
		Config:           model.TenantConfig{AllowSignup: true},
	}, nil)

	// Should fetch providers under default partition (100)
	storage.GetIdentityProvidersByTypeAndPartitionMock.Expect(minimock.AnyContext, tenantID, defaultPartID, model.UsernamePasswordIDPType).Return(nil, nil)

	// Since partition resolution returns empty, the direct access fallback triggers GetEnabledIdentityProviders
	storage.GetEnabledIdentityProvidersMock.Expect(minimock.AnyContext, tenantID).Return([]model.IdentityProvider{
		{
			ID:          uuid.New(),
			IDPType:     model.UsernamePasswordIDPType,
			PartitionID: defaultPartID,
			Enabled:     true,
			Alias:       "fallback-local-login",
		},
	}, nil)

	cmd := port.GetSignupContextCommand{
		TenantID:       tenantID,
		InteractionID:  "", // Direct access
		ConsumeSession: false,
	}

	resp, err := svc.GetSignupContext(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.Provider == nil {
		t.Fatal("expected fallback provider to be resolved")
	}
	if resp.Provider.Alias != "fallback-local-login" {
		t.Errorf("expected fallback provider alias 'fallback-local-login', got %s", resp.Provider.Alias)
	}
}

// signupWorld is a tenant with open registration and a local accounts directory, over the real in-memory storage and the
// real profile service; only the password hash is a stand-in.
type signupWorld struct {
	storage  *memory.Storage
	clock    *portmock.MockClock
	svc      *UserRegistrationService
	tenant   model.Tenant
	partID   int64
	provider model.IdentityProvider
}

func newSignupWorld(t *testing.T) *signupWorld {
	t.Helper()
	ctrl := minimock.NewController(t)
	ctx := context.Background()
	storage := memory.NewStorage("production")
	clock := portmock.NewMockClock(time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC))
	crypto := portmock.NewCryptoMock(ctrl)
	crypto.HashCredentialMock.Optional().Set(func(plain string) (string, error) { return "hashed:" + plain, nil })

	tenant := model.Tenant{ID: uuid.New(), Name: "Acme", Domain: "acme.example.com", IsActive: true, Config: model.TenantConfig{AllowSignup: true}}
	require.NoError(t, storage.CreateTenant(ctx, tenant))
	stored, err := storage.ResolveTenantByUUID(ctx, tenant.ID)
	require.NoError(t, err)

	w := &signupWorld{storage: storage, clock: clock, tenant: *stored, partID: *stored.DefaultPartition}
	w.provider = w.addProvider(t, "local", model.UsernamePasswordIDPType, true, w.partID)
	profiles := NewUserProfileService(storage, storage, crypto, clock)
	w.svc = NewUserRegistrationService(storage, storage, profiles, clock)
	return w
}

func (w *signupWorld) addProvider(t *testing.T, alias, idpType string, enabled bool, partitionID int64) model.IdentityProvider {
	t.Helper()
	p := model.IdentityProvider{ID: uuid.New(), TenantID: w.tenant.ID, IDPType: idpType, Enabled: enabled, Alias: alias, Name: alias, PartitionID: partitionID}
	require.NoError(t, w.storage.CreateIdentityProvider(context.Background(), w.tenant.ID, p))
	return p
}

func (w *signupWorld) closeSignup(t *testing.T) {
	t.Helper()
	w.tenant.Config.AllowSignup = false
	require.NoError(t, w.storage.CreateTenant(context.Background(), w.tenant))
}

func (w *signupWorld) register(overrides func(*port.RegisterUserCommand)) (*model.UserProfile, error) {
	cmd := port.RegisterUserCommand{
		TenantID: w.tenant.ID, ProviderID: w.provider.ID,
		Username: "alice", Email: "alice@example.com", FirstName: "Alice", LastName: "Liddell", Password: "correct horse",
	}
	if overrides != nil {
		overrides(&cmd)
	}
	return w.svc.RegisterUser(context.Background(), cmd)
}

func (w *signupWorld) profiles(t *testing.T) []model.UserProfile {
	t.Helper()
	all, err := w.storage.GetUserProfilesByTenant(context.Background(), w.tenant.ID, w.partID)
	require.NoError(t, err)
	return all
}

func TestUserRegistrationService_RegisterUser_CreatesAnActivatedAccountInThePartitionOfTheProvider(t *testing.T) {
	w := newSignupWorld(t)

	profile, err := w.register(func(c *port.RegisterUserCommand) {
		c.Username, c.Email, c.FirstName, c.LastName = "  alice  ", "  alice@example.com ", " Alice ", " Liddell "
	})

	require.NoError(t, err)
	assert.Equal(t, "alice", profile.PreferredUsername, "the input is trimmed")
	assert.Equal(t, "alice@example.com", profile.Email)
	assert.Equal(t, "Alice Liddell", profile.Name)
	assert.Equal(t, model.LifecycleActivated, profile.LifecycleState)
	assert.Equal(t, w.partID, profile.PartitionID)
	assert.Equal(t, w.clock.Now(), profile.CreatedAt)

	cred, err := w.storage.GetPasswordCredentialByProfileID(context.Background(), w.tenant.ID, w.partID, profile.ID, w.provider.ID)
	require.NoError(t, err)
	assert.Equal(t, "hashed:correct horse", cred.Argon2Hash, "the password is stored hashed, as typed (not trimmed)")
}

func TestUserRegistrationService_RegisterUser_AProviderThatLogsInByEmailUsesTheEmailAsTheUsername(t *testing.T) {
	w := newSignupWorld(t)
	by := w.provider
	by.Config.UsernameField = "email"
	require.NoError(t, w.storage.CreateIdentityProvider(context.Background(), w.tenant.ID, by))

	profile, err := w.register(nil)

	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", profile.PreferredUsername)
}

func TestUserRegistrationService_RegisterUser_ATenantThatClosedRegistrationTakesNobody(t *testing.T) {
	w := newSignupWorld(t)
	w.closeSignup(t)

	profile, err := w.register(nil)

	assert.ErrorIs(t, err, port.ErrRegistrationDisabled)
	assert.Nil(t, profile)
	assert.Empty(t, w.profiles(t), "nothing was created")
}

func TestUserRegistrationService_RegisterUser_OnlyAnEnabledLocalDirectoryTakesRegistrations(t *testing.T) {
	w := newSignupWorld(t)
	federated := w.addProvider(t, "sso", model.OpenIDConnectIDPType, true, w.partID)
	disabled := w.addProvider(t, "off", model.UsernamePasswordIDPType, false, w.partID)

	for name, id := range map[string]uuid.UUID{"federated": federated.ID, "disabled": disabled.ID} {
		_, err := w.register(func(c *port.RegisterUserCommand) { c.ProviderID = id })
		assert.ErrorIs(t, err, port.ErrRegistrationDisabled, name)
	}

	_, err := w.register(func(c *port.RegisterUserCommand) { c.ProviderID = uuid.New() })
	assert.ErrorIs(t, err, port.ErrIdentityProviderNotFound, "a provider the tenant does not have")
	assert.Empty(t, w.profiles(t))
}

func TestUserRegistrationService_RegisterUser_RefusesEachFieldThatBreaksItsRule(t *testing.T) {
	tooLong := func(n int) string { return repeat("a", n) }
	cases := []struct {
		name   string
		change func(*port.RegisterUserCommand)
		field  string
	}{
		{"empty username", func(c *port.RegisterUserCommand) { c.Username = "   " }, "username"},
		{"username over 64 bytes", func(c *port.RegisterUserCommand) { c.Username = tooLong(65) }, "username"},
		{"username with a space inside", func(c *port.RegisterUserCommand) { c.Username = "al ice" }, "username"},
		{"username with markup", func(c *port.RegisterUserCommand) { c.Username = "<b>alice</b>" }, "username"},
		{"empty email", func(c *port.RegisterUserCommand) { c.Email = "" }, "email"},
		{"email over 255 bytes", func(c *port.RegisterUserCommand) { c.Email = tooLong(256) }, "email"},
		{"first name over 64 bytes", func(c *port.RegisterUserCommand) { c.FirstName = tooLong(65) }, "name"},
		{"last name over 64 bytes", func(c *port.RegisterUserCommand) { c.LastName = tooLong(65) }, "name"},
		{"password of 7 characters", func(c *port.RegisterUserCommand) { c.Password = "1234567" }, "password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newSignupWorld(t)

			_, err := w.register(tc.change)

			var verr *port.ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Contains(t, verr.Fields, tc.field)
			assert.Len(t, verr.Fields, 1, "only the broken rule is reported")
			assert.Empty(t, w.profiles(t), "a refused form creates nothing")
		})
	}
}

func TestUserRegistrationService_RegisterUser_BoundariesAreAcceptedAndEveryBrokenRuleIsReportedAtOnce(t *testing.T) {
	w := newSignupWorld(t)

	_, err := w.register(func(c *port.RegisterUserCommand) {
		c.Username, c.Email, c.FirstName, c.LastName, c.Password = repeat("a", 64), repeat("b", 243)+"@example.com", repeat("c", 64), repeat("d", 64), "12345678"
	})
	require.NoError(t, err, "64, 255, 64, 64 bytes and 8 characters are all inside the limits")

	_, err = w.register(func(c *port.RegisterUserCommand) { c.Username, c.Email, c.Password = "", "", "" })

	var verr *port.ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Len(t, verr.Fields, 3, "the form shows all of them in one round trip")
}

func TestUserRegistrationService_RegisterUser_ATakenNameOrEmailIsRefusedAndNamesTheReason(t *testing.T) {
	w := newSignupWorld(t)
	_, err := w.register(nil)
	require.NoError(t, err)

	_, sameName := w.register(func(c *port.RegisterUserCommand) { c.Email = "other@example.com" })
	_, sameEmail := w.register(func(c *port.RegisterUserCommand) { c.Username = "bob" })

	assert.ErrorIs(t, sameName, port.ErrUsernameAlreadyExists)
	assert.ErrorIs(t, sameEmail, port.ErrEmailAlreadyExists)
	assert.Len(t, w.profiles(t), 1)
}

func TestUserRegistrationService_RegisterUser_AnInactiveTenantIsRefusedBeforeAnythingElse(t *testing.T) {
	w := newSignupWorld(t)
	w.tenant.IsActive = false
	require.NoError(t, w.storage.CreateTenant(context.Background(), w.tenant))

	_, err := w.register(nil)

	assert.ErrorIs(t, err, port.ErrTenantInactive)
}

func TestUserRegistrationService_ApproveUserRequest_ActivatesAPendingProfileInPlace(t *testing.T) {
	w := newSignupWorld(t)
	pending := model.UserProfile{ID: uuid.New(), TenantID: w.tenant.ID, PartitionID: w.partID, PreferredUsername: "carol", Email: "carol@example.com", LifecycleState: model.LifecycleRequested}
	require.NoError(t, w.storage.SaveUserProfile(context.Background(), w.tenant.ID, w.partID, pending))
	w.clock.Advance(time.Hour)

	err := w.svc.ApproveUserRequest(context.Background(), port.ApproveUserCommand{TenantID: w.tenant.ID, PartitionID: w.partID, ProfileID: pending.ID})

	require.NoError(t, err)
	all := w.profiles(t)
	require.Len(t, all, 1, "the profile was updated, not saved a second time")
	assert.Equal(t, model.LifecycleActivated, all[0].LifecycleState)
	assert.Equal(t, "carol", all[0].PreferredUsername)
}

func TestUserRegistrationService_ApproveUserRequest_OnlyAPendingRequestCanBeApproved(t *testing.T) {
	w := newSignupWorld(t)
	active, err := w.register(nil)
	require.NoError(t, err)

	errActive := w.svc.ApproveUserRequest(context.Background(), port.ApproveUserCommand{TenantID: w.tenant.ID, PartitionID: w.partID, ProfileID: active.ID})
	errUnknown := w.svc.ApproveUserRequest(context.Background(), port.ApproveUserCommand{TenantID: w.tenant.ID, PartitionID: w.partID, ProfileID: uuid.New()})
	errOtherPartition := w.svc.ApproveUserRequest(context.Background(), port.ApproveUserCommand{TenantID: w.tenant.ID, PartitionID: w.partID + 99, ProfileID: active.ID})

	assert.ErrorContains(t, errActive, "not in a pending request state")
	assert.ErrorIs(t, errUnknown, port.ErrUserProfileNotFound)
	assert.ErrorIs(t, errOtherPartition, port.ErrUserProfileNotFound, "a request is approved in its own partition only")
}

func TestUserRegistrationService_GetSignupContext_ReachedDirectlyItOffersTheLocalDirectoryOfTheDefaultPartition(t *testing.T) {
	w := newSignupWorld(t)
	part, err := w.storage.CreatePartition(context.Background(), w.tenant.ID, "Other", "other")
	require.NoError(t, err)
	w.addProvider(t, "other", model.UsernamePasswordIDPType, true, part.ID)

	for _, interaction := range []string{"", "not-a-uuid", uuid.NewString()} {
		resp, err := w.svc.GetSignupContext(context.Background(), port.GetSignupContextCommand{TenantID: w.tenant.ID, InteractionID: interaction})

		require.NoError(t, err, interaction)
		require.NotNil(t, resp.Provider, interaction)
		assert.Equal(t, w.provider.ID, resp.Provider.ID, "%q: the directory of the default partition", interaction)
		assert.Nil(t, resp.InteractionSession, "%q: no session was bound", interaction)
	}
}

func TestUserRegistrationService_GetSignupContext_ASessionOfAnotherTenantIsNotBound(t *testing.T) {
	w := newSignupWorld(t)
	foreign := model.InteractionSession{ID: uuid.New(), TenantID: uuid.New(), PartitionID: w.partID, ClientID: "c"}
	require.NoError(t, w.storage.SaveInteractionSession(context.Background(), foreign))

	resp, err := w.svc.GetSignupContext(context.Background(), port.GetSignupContextCommand{TenantID: w.tenant.ID, InteractionID: foreign.ID.String(), ConsumeSession: true})

	require.NoError(t, err)
	assert.Nil(t, resp.InteractionSession)
	_, still := w.storage.GetInteractionSession(context.Background(), foreign.TenantID, foreign.ID)
	assert.NoError(t, still, "asking for another tenant's session does not consume it")
}

func TestUserRegistrationService_GetSignupContext_ConsumingTheSessionTakesItOnce(t *testing.T) {
	w := newSignupWorld(t)
	sess := model.InteractionSession{ID: uuid.New(), TenantID: w.tenant.ID, PartitionID: w.partID, ClientID: "c"}
	require.NoError(t, w.storage.SaveInteractionSession(context.Background(), sess))
	cmd := port.GetSignupContextCommand{TenantID: w.tenant.ID, InteractionID: sess.ID.String()}

	peek, err := w.svc.GetSignupContext(context.Background(), cmd)
	require.NoError(t, err)
	cmd.ConsumeSession = true
	taken, err := w.svc.GetSignupContext(context.Background(), cmd)
	require.NoError(t, err)
	again, err := w.svc.GetSignupContext(context.Background(), cmd)
	require.NoError(t, err)

	require.NotNil(t, peek.InteractionSession)
	require.NotNil(t, taken.InteractionSession)
	assert.Equal(t, sess.ID, taken.InteractionSession.ID)
	assert.Nil(t, again.InteractionSession, "a second use of the same sign-in finds nothing")
}

func TestUserRegistrationService_GetSignupContext_WithoutALocalDirectoryThereIsNoProvider(t *testing.T) {
	w := newSignupWorld(t)
	require.NoError(t, w.storage.DeleteIdentityProvider(context.Background(), w.tenant.ID, w.provider.ID))
	w.addProvider(t, "sso", model.OpenIDConnectIDPType, true, w.partID)

	resp, err := w.svc.GetSignupContext(context.Background(), port.GetSignupContextCommand{TenantID: w.tenant.ID})

	require.NoError(t, err)
	assert.Nil(t, resp.Provider, "a federated provider has no sign-up form")
}

func TestUserRegistrationService_GetSignupContext_ATenantThatClosedRegistrationOffersNoForm(t *testing.T) {
	w := newSignupWorld(t)
	w.closeSignup(t)

	_, err := w.svc.GetSignupContext(context.Background(), port.GetSignupContextCommand{TenantID: w.tenant.ID})

	assert.ErrorIs(t, err, port.ErrRegistrationDisabled)
}

func repeat(s string, n int) string {
	out := make([]byte, 0, n*len(s))
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}
