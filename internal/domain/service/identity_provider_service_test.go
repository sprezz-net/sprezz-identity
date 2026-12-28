package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/gojuno/minimock/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newDiscoveryFixture(t *testing.T) (*IdentityProviderService, *portmock.FederationClientMock) {
	t.Helper()
	ctrl := minimock.NewController(t)
	fc := portmock.NewFederationClientMock(ctrl)
	svc := NewIdentityProviderService(
		portmock.NewStorageMock(ctrl),
		portmock.NewAdminStorageMock(ctrl),
		portmock.NewCryptoMock(ctrl),
		portmock.NewMockClock(time.Now()),
		fc,
	)
	return svc, fc
}

func TestIdentityProviderService_DiscoverOIDC_DelegatesToFederationClient(t *testing.T) {
	svc, fc := newDiscoveryFixture(t)
	endpoint := "https://idp.example.com/.well-known/openid-configuration"
	want := &model.OIDCDiscoveryMetadata{
		Issuer:             "https://idp.example.com",
		ScopesSupported:    []string{"openid", "email"},
		ACRValuesSupported: []string{"mfa"},
	}

	fc.FetchOIDCDiscoveryMetadataMock.Expect(minimock.AnyContext, endpoint).Return(want, nil)

	got, err := svc.DiscoverOIDC(context.Background(), endpoint)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestIdentityProviderService_DiscoverOIDC_RequiresEndpoint(t *testing.T) {
	svc, _ := newDiscoveryFixture(t)

	got, err := svc.DiscoverOIDC(context.Background(), "")
	assert.Error(t, err)
	assert.Nil(t, got)
}

func TestIdentityProviderService_DiscoverOIDC_PropagatesClientErrors(t *testing.T) {
	svc, fc := newDiscoveryFixture(t)
	boom := errors.New("secure boundary restriction rejected target scheme")

	fc.FetchOIDCDiscoveryMetadataMock.Return(nil, boom)

	_, err := svc.DiscoverOIDC(context.Background(), "http://idp.example.com/.well-known/openid-configuration")
	assert.ErrorIs(t, err, boom)
}

// ResolveFederatedLevels is the one live policy that turns what an identity provider says (its acr and amr) into the
// assurance levels of a sign-in. The step-up design builds on it, so its rules are written down here as they are
// (docs/private/prio.md, "Assurance levels"): a change to the policy has to change these tests on purpose.

func resolveLevels(config model.IdentityProviderConfig, acr string, amr ...string) model.ResolvedAssurance {
	return NewIdentityProviderService(nil, nil, nil, nil, nil).ResolveFederatedLevels(config, acr, amr)
}

func TestResolveFederatedLevels_StartsFromTheLevelsOfTheProviderAndNeverBelowOne(t *testing.T) {
	assert.Equal(t, model.ResolvedAssurance{AAL: 2, IAL: 3}, resolveLevels(model.IdentityProviderConfig{AAL: 2, IAL: 3}, ""))
	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, resolveLevels(model.IdentityProviderConfig{}, ""), "unset is the lowest level")
	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, resolveLevels(model.IdentityProviderConfig{AAL: -4, IAL: -2}, ""), "and a negative one is not trusted")
}

func TestResolveFederatedLevels_AnUpstreamACRThatIsMappedSetsBothLevels(t *testing.T) {
	config := model.IdentityProviderConfig{
		AAL: 1, IAL: 1,
		AcrToTuple: map[string]model.AcrTuple{
			"urn:mfa":      {AAL: 2, IAL: 0},
			"urn:verified": {AAL: 0, IAL: 3},
			"urn:both":     {AAL: 3, IAL: 2},
			"urn:wild":     {AAL: 9, IAL: 9},
		},
	}

	assert.Equal(t, model.ResolvedAssurance{AAL: 2, IAL: 1}, resolveLevels(config, "urn:mfa"), "a level the tuple leaves at 0 stays the default of the provider")
	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 3}, resolveLevels(config, "urn:verified"))
	assert.Equal(t, model.ResolvedAssurance{AAL: 3, IAL: 2}, resolveLevels(config, "urn:both"))
	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, resolveLevels(config, "urn:wild"), "a level outside 1 to 3 is ignored")
	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, resolveLevels(config, "urn:unknown"), "an acr nobody mapped changes nothing")
	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, resolveLevels(config, ""), "and no acr changes nothing")
}

func TestResolveFederatedLevels_NoACRIsNeverLookedUpEvenUnderAnEmptyName(t *testing.T) {
	config := model.IdentityProviderConfig{AAL: 1, IAL: 1, AcrToTuple: map[string]model.AcrTuple{"": {AAL: 3, IAL: 3}}}

	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, resolveLevels(config, ""), "a provider that sends no acr is not given the level of a mapping with an empty key")
}

func TestResolveFederatedLevels_AnACRCanLowerTheLevelOfTheProvider(t *testing.T) {
	config := model.IdentityProviderConfig{AAL: 3, IAL: 3, AcrToTuple: map[string]model.AcrTuple{"urn:weak": {AAL: 1, IAL: 1}}}

	got := resolveLevels(config, "urn:weak")

	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, got, "a mapped acr is believed over the default, in either direction")
}

func TestResolveFederatedLevels_AnUpstreamMethodCanOnlyRaiseTheAuthenticationLevel(t *testing.T) {
	config := model.IdentityProviderConfig{AAL: 2, IAL: 1, AmrToAAL: map[string]int{"otp": 2, "hwk": 3, "pwd": 1, "odd": 7}}

	assert.Equal(t, 3, resolveLevels(config, "", "pwd", "hwk").AAL, "the highest mapped method wins")
	assert.Equal(t, 3, resolveLevels(config, "", "hwk", "pwd").AAL, "whatever the order they are listed in: the highest, not the last")
	assert.Equal(t, 2, resolveLevels(config, "", "pwd").AAL, "a lower one never lowers the default")
	assert.Equal(t, 3, resolveLevels(config, "", " HWK ").AAL, "methods are compared trimmed and lower-cased")
	assert.Equal(t, 2, resolveLevels(config, "", "odd").AAL, "a level outside 1 to 3 is ignored")
	assert.Equal(t, 2, resolveLevels(config, "", "unmapped").AAL, "a method nobody mapped changes nothing")
	assert.Equal(t, 2, resolveLevels(config, "").AAL)
	assert.Equal(t, 1, resolveLevels(config, "", "hwk").IAL, "methods say nothing about identity assurance")
}

func TestResolveFederatedLevels_AMapOfMethodsIsAppliedAfterTheACR(t *testing.T) {
	config := model.IdentityProviderConfig{
		AAL: 1, IAL: 1,
		AcrToTuple: map[string]model.AcrTuple{"urn:mfa": {AAL: 2}},
		AmrToAAL:   map[string]int{"hwk": 3},
	}

	assert.Equal(t, 3, resolveLevels(config, "urn:mfa", "hwk").AAL, "the method raises what the acr set")
	assert.Equal(t, 2, resolveLevels(config, "urn:mfa", "pwd").AAL, "and an unmapped one leaves it")
}

func TestResolveFederatedLevels_WithoutMapsTheProviderSendsNothingThatCounts(t *testing.T) {
	config := model.IdentityProviderConfig{AAL: 1, IAL: 1}

	got := resolveLevels(config, "urn:anything", "hwk", "mfa")

	assert.Equal(t, model.ResolvedAssurance{AAL: 1, IAL: 1}, got, "no RFC 8176 fallback: an unmapped provider gets its base level whatever it sends")
}

func TestIdentityProviderService_ListsWhatTheStorageHolds(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	svc := NewIdentityProviderService(storage, portmock.NewAdminStorageMock(ctrl), portmock.NewCryptoMock(ctrl), portmock.NewMockClock(time.Now()), nil)
	tenant := uuid.New()
	providers := []model.IdentityProvider{{Alias: "corp"}}
	partitions := []model.PartitionWithProviders{{Providers: providers}}
	storage.GetIdentityProvidersMock.Expect(minimock.AnyContext, tenant).Return(providers, nil)
	storage.GetPartitionsWithProvidersMock.Expect(minimock.AnyContext, tenant).Return(partitions, nil)

	gotProviders, err := svc.GetIdentityProviders(context.Background(), tenant)
	require.NoError(t, err)
	gotPartitions, err := svc.GetPartitionsWithProviders(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, providers, gotProviders)
	assert.Equal(t, partitions, gotPartitions)
}

func TestIdentityProviderService_ListsFailWithTheStorage(t *testing.T) {
	ctrl := minimock.NewController(t)
	storage := portmock.NewStorageMock(ctrl)
	svc := NewIdentityProviderService(storage, portmock.NewAdminStorageMock(ctrl), portmock.NewCryptoMock(ctrl), portmock.NewMockClock(time.Now()), nil)
	down := errors.New("storage is down")
	storage.GetIdentityProvidersMock.Return(nil, down)
	storage.GetPartitionsWithProvidersMock.Return(nil, down)

	_, err := svc.GetIdentityProviders(context.Background(), uuid.New())
	assert.ErrorIs(t, err, down)
	_, err = svc.GetPartitionsWithProviders(context.Background(), uuid.New())
	assert.ErrorIs(t, err, down)
}
