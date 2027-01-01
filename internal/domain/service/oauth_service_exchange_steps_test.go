package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scopes of an exchange: the defaults of the group, or the standard OIDC ones if it has none, kept within what the tenant
// predefines. If nothing of them is left the tenant does not narrow them to nothing, as it always was.
func TestExchangeScopes_TheDefaultsOfTheGroupWithinTheCeilingOfTheTenant(t *testing.T) {
	cases := map[string]struct {
		defaults   []string
		predefined []string
		want       []string
	}{
		"the defaults, no ceiling":         {[]string{"openid", "api.read"}, nil, []string{"openid", "api.read"}},
		"no defaults, no ceiling":          {nil, nil, []string{"openid", "profile", "email"}},
		"cut to the ceiling":               {[]string{"openid", "api.read", "admin"}, []string{"openid", "api.read"}, []string{"openid", "api.read"}},
		"the fallback is cut as well":      {nil, []string{"openid", "email"}, []string{"openid", "email"}},
		"nothing in common keeps them all": {[]string{"admin"}, []string{"openid"}, []string{"admin"}},
		"the order of the group is kept":   {[]string{"email", "openid"}, []string{"openid", "email"}, []string{"email", "openid"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tenant := &model.Tenant{Config: model.TenantConfig{PredefinedScopes: tc.predefined}}

			got := exchangeScopes(&model.ApplicationGroup{DefaultScopes: tc.defaults}, tenant)

			assert.Equal(t, tc.want, got)
		})
	}
}

// exchangeFaults fails the reads and writes that the steps of an exchange do after the token has been verified.
type exchangeFaults struct {
	port.Storage
	partitionErr, trackErr, linkErr error
}

func (f *exchangeFaults) GetPartitionByID(ctx context.Context, tenantID uuid.UUID, id int64) (*model.Partition, error) {
	if f.partitionErr != nil {
		return nil, f.partitionErr
	}
	return f.Storage.GetPartitionByID(ctx, tenantID, id)
}

func (f *exchangeFaults) TrackUserLogin(ctx context.Context, tenantID uuid.UUID, partitionID int64, profileID, providerID uuid.UUID, sub string, at time.Time) error {
	if f.trackErr != nil {
		return f.trackErr
	}
	return f.Storage.TrackUserLogin(ctx, tenantID, partitionID, profileID, providerID, sub, at)
}

func (f *exchangeFaults) RecordClientSessionLink(ctx context.Context, tenantID uuid.UUID, sessionID, clientID string, at time.Time) error {
	if f.linkErr != nil {
		return f.linkErr
	}
	return f.Storage.RecordClientSessionLink(ctx, tenantID, sessionID, clientID, at)
}

func (w *exchangeWorld) withFaults() *exchangeFaults {
	faults := &exchangeFaults{Storage: w.exchange.storage}
	w.exchange.storage = faults
	return faults
}

var errExchangeStorage = errors.New("the database is down")

// A provider whose partition cannot be read is a fault of the server, not a refusal of the token.
func TestExchange_APartitionThatCannotBeReadIsAFaultAndNotARefusal(t *testing.T) {
	w := newExchangeWorld(t, nil)
	w.withFaults().partitionErr = errExchangeStorage

	tokens, err := w.do()

	assert.Nil(t, tokens)
	require.ErrorIs(t, err, errExchangeStorage)
	assert.NotErrorIs(t, err, port.ErrInvalidGrant)
	assert.ErrorContains(t, err, "failed to resolve partition tracking metadata")
}

// A login that cannot be counted does not stop the exchange: the count is bookkeeping and the user is who they are.
func TestExchange_ALoginThatCannotBeCountedDoesNotStopTheExchange(t *testing.T) {
	w := newExchangeWorld(t, nil)
	w.withFaults().trackErr = errExchangeStorage

	tokens, err := w.do()

	require.NoError(t, err)
	assert.NotEmpty(t, tokens.AccessToken)
}

// The link between the session and the client is what single sign-out follows, so an exchange that cannot record it gives no tokens.
func TestExchange_AnExchangeThatCannotLinkTheClientToItsSessionGivesNoTokens(t *testing.T) {
	w := newExchangeWorld(t, nil)
	w.withFaults().linkErr = errExchangeStorage

	tokens, err := w.do()

	assert.Nil(t, tokens)
	require.ErrorIs(t, err, errExchangeStorage)
	assert.ErrorContains(t, err, "failed to log client session association")
}
