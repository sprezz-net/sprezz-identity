package crypto

import (
	"context"
	"net/http"
	"testing"
	"time"

	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/port/portmock"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// rekeyNewKey and rekeyThirdKey are the keys an operator moves to; testMasterKey is the one the tenants start with.
	rekeyNewKey   = "hex:6ab237246d32cd2ae694256a9ad4dda0bf78b9718e8220ea0a16573fca000386"
	rekeyThirdKey = "hex:0f1e2d3c4b5a69788796a5b4c3d2e1f000112233445566778899aabbccddeeff"
	rekeyDomain   = "rekey.example.com"
	rekeyLead     = 15 * time.Minute
)

// rekeyWorld is a tenant whose keys were made by a node that runs the old master key, and a rekeyer that runs the new
// one with the old as the previous key: the state in which an operator starts the command.
type rekeyWorld struct {
	t       *testing.T
	store   *memory.Storage
	clock   *portmock.MockClock
	tenant  model.Tenant
	oldNode *JWTSigner
	rekeyer *Rekeyer
}

func newRekeyWorld(t *testing.T) *rekeyWorld {
	t.Helper()
	w := &rekeyWorld{t: t, store: memory.NewStorage("unittest"), clock: portmock.NewMockClock(time.Now().UTC())}
	w.tenant = w.addTenant(rekeyDomain)
	w.oldNode = w.node(testMasterKey, "")
	_, err := w.oldNode.JWKSForTenant(context.Background(), rekeyDomain, "https")
	require.NoError(t, err)
	// key IDs carry the time of their creation, so keys made later must be made later
	w.clock.Advance(time.Second)
	w.rekeyer = NewRekeyer(w.node(rekeyNewKey, testMasterKey), w.store)
	return w
}

func (w *rekeyWorld) addTenant(domain string) model.Tenant {
	w.t.Helper()
	tenant := model.Tenant{ID: uuid.New(), Name: domain, Domain: domain, Scheme: "https", IsActive: true}
	require.NoError(w.t, w.store.CreateTenant(context.Background(), tenant))
	return tenant
}

// node is a fresh server node over the shared storage: its keyrings start empty, as after a restart.
func (w *rekeyWorld) node(key, previous string) *JWTSigner {
	w.t.Helper()
	return w.nodeOver(w.store, key, previous)
}

func (w *rekeyWorld) nodeOver(storage Storage, key, previous string) *JWTSigner {
	w.t.Helper()
	signer, err := NewJWTSigner(storage, w.clock, http.DefaultClient, key, "admin.example.com", "unittest", WithPreviousMasterKey(previous))
	require.NoError(w.t, err)
	return signer
}

func (w *rekeyWorld) run(opts port.RekeyOptions) port.RekeyReport {
	w.t.Helper()
	if opts.RotateSigningKeys && opts.LeadTime == 0 {
		opts.LeadTime = rekeyLead
	}
	report, err := w.rekeyer.Rekey(context.Background(), opts)
	require.NoError(w.t, err)
	return report
}

func (w *rekeyWorld) apply(opts port.RekeyOptions) port.RekeyReport {
	opts.Apply = true
	return w.run(opts)
}

func (w *rekeyWorld) storedDEK(id uuid.UUID) (wrapped, nonce []byte) {
	w.t.Helper()
	wrapped, nonce, err := w.store.GetTenantDEK(context.Background(), id)
	require.NoError(w.t, err)
	return append([]byte(nil), wrapped...), append([]byte(nil), nonce...)
}

// rows are the stored key rows of a tenant, copied so a later write cannot change what a test compares with.
func (w *rekeyWorld) rows(id uuid.UUID) []model.SigningKey {
	w.t.Helper()
	rows, err := w.store.GetSigningKeysForRekey(context.Background(), id)
	require.NoError(w.t, err)
	copied := make([]model.SigningKey, len(rows))
	for i, r := range rows {
		r.RawEncryptedPrivateKey = append([]byte(nil), r.RawEncryptedPrivateKey...)
		r.CryptoNonce = append([]byte(nil), r.CryptoNonce...)
		copied[i] = r
	}
	return copied
}

// rotateKeys ages the keys of the tenant by one rotation, the way the maintenance does: the next keys are staged, then
// they start signing and the keys that signed are demoted.
func (w *rekeyWorld) rotateKeys(node *JWTSigner) {
	w.t.Helper()
	ctx := context.Background()
	w.clock.Advance(testPolicy.RotationInterval)
	_, err := node.MaintainKeys(ctx, testPolicy)
	require.NoError(w.t, err)
	w.clock.Advance(testPolicy.LeadTime)
	_, err = node.MaintainKeys(ctx, testPolicy)
	require.NoError(w.t, err)
}

func claimsFor(domain string) model.TokenClaims {
	return model.TokenClaims{BaseTokenClaims: model.BaseTokenClaims{
		TokenID: "t1", Issuer: "https://" + domain, TenantID: uuid.New(), Subject: "user-1", ClientID: "c1",
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}}
}

// signWith signs a token as a node does, which also shows that the node can read the keys of the tenant.
func signWith(node *JWTSigner, alg model.SignatureAlgorithm) (string, error) {
	return node.SignAccessToken(context.Background(), claimsFor(rekeyDomain), alg)
}

func resultOf(t *testing.T, report port.RekeyReport, domain string) port.TenantRekey {
	t.Helper()
	for _, r := range report.Tenants {
		if r.Domain == domain {
			return r
		}
	}
	require.Failf(t, "tenant not in the report", "%s", domain)
	return port.TenantRekey{}
}

func TestRekey_ANodeWithThePreviousKeyReadsKeysWrappedWithIt(t *testing.T) {
	w := newRekeyWorld(t)
	before, err := signWith(w.oldNode, model.AlgRS256)
	require.NoError(t, err)
	both := w.node(rekeyNewKey, testMasterKey)

	token, err := signWith(both, model.AlgRS256)

	require.NoError(t, err, "a node with both keys opens a key wrapped with the old one")
	_, err = w.oldNode.VerifyToken(token)
	assert.NoError(t, err, "and uses the very same signing keys: its token verifies at the old node")
	_, err = both.VerifyToken(before)
	assert.NoError(t, err, "and the token of the old node verifies at it")

	_, err = signWith(w.node(rekeyNewKey, ""), model.AlgRS256)
	assert.Error(t, err, "without the previous key the new key opens nothing yet")
}

func TestRekey_ADryRunWritesNothing(t *testing.T) {
	w := newRekeyWorld(t)
	wrapped, nonce := w.storedDEK(w.tenant.ID)

	report := w.run(port.RekeyOptions{})

	result := resultOf(t, report, rekeyDomain)
	assert.True(t, result.Rewrapped, "it says what it would do")
	assert.True(t, result.WrappedWithPrevious)
	assert.Equal(t, 1, report.Changed())
	wrappedAfter, nonceAfter := w.storedDEK(w.tenant.ID)
	assert.Equal(t, wrapped, wrappedAfter)
	assert.Equal(t, nonce, nonceAfter)
}

func TestRekey_WrapsTheDEKWithTheNewKeyAndChangesNoSigningKey(t *testing.T) {
	w := newRekeyWorld(t)
	token, err := signWith(w.oldNode, model.AlgES256)
	require.NoError(t, err)
	wrapped, _ := w.storedDEK(w.tenant.ID)
	rowsBefore := w.rows(w.tenant.ID)

	report := w.apply(port.RekeyOptions{})

	require.Zero(t, report.Failed())
	assert.True(t, resultOf(t, report, rekeyDomain).Rewrapped)
	wrappedAfter, _ := w.storedDEK(w.tenant.ID)
	assert.NotEqual(t, wrapped, wrappedAfter, "the DEK is wrapped again")
	assert.Equal(t, rowsBefore, w.rows(w.tenant.ID), "the signing keys are the same bytes: the DEK itself did not change")

	newOnly := w.node(rekeyNewKey, "")
	_, err = signWith(newOnly, model.AlgRS256)
	require.NoError(t, err, "the new key alone opens it now")
	_, err = newOnly.VerifyToken(token)
	assert.NoError(t, err, "tokens signed before still verify")
	_, err = w.node(testMasterKey, "").JWKSForTenant(context.Background(), rekeyDomain, "https")
	assert.Error(t, err, "the old key opens nothing anymore")
}

func TestRekey_RunningItAgainDoesNothing(t *testing.T) {
	w := newRekeyWorld(t)
	w.apply(port.RekeyOptions{})
	wrapped, nonce := w.storedDEK(w.tenant.ID)

	report := w.apply(port.RekeyOptions{})

	assert.Zero(t, report.Changed())
	assert.Zero(t, report.Failed())
	assert.Contains(t, resultOf(t, report, rekeyDomain).Note, "already")
	wrappedAfter, nonceAfter := w.storedDEK(w.tenant.ID)
	assert.Equal(t, wrapped, wrappedAfter)
	assert.Equal(t, nonce, nonceAfter)
}

func TestRekey_ATenantWhoseKeyNeitherMasterKeyOpensIsReportedAndTheOthersAreDone(t *testing.T) {
	w := newRekeyWorld(t)
	other := w.addTenant("other.example.com")
	_, err := w.oldNode.JWKSForTenant(context.Background(), other.Domain, "https")
	require.NoError(t, err)
	// the DEK of the other tenant is wrapped with a key that neither configured master key is
	stranger := w.node(rekeyThirdKey, "")
	wrapped, nonce, err := stranger.encryptDEK(make([]byte, 32))
	require.NoError(t, err)
	_, oldNonce := w.storedDEK(other.ID)
	require.NoError(t, w.store.RewrapTenantDEK(context.Background(), other.ID, oldNonce, wrapped, nonce))

	report := w.apply(port.RekeyOptions{})

	assert.Equal(t, 1, report.Failed())
	require.Error(t, resultOf(t, report, other.Domain).Err)
	assert.Contains(t, resultOf(t, report, other.Domain).Err.Error(), "neither SPREZZ_MASTER_KEY nor SPREZZ_MASTER_KEY_PREVIOUS")
	assert.NoError(t, resultOf(t, report, rekeyDomain).Err, "the failure of one tenant does not stop the others")
	assert.True(t, resultOf(t, report, rekeyDomain).Rewrapped)
}

// kidsOfRows are the key IDs of stored rows.
func kidsOfRows(rows []model.SigningKey) []string {
	kids := make([]string, 0, len(rows))
	for _, r := range rows {
		kids = append(kids, r.Kid)
	}
	return kids
}

func TestRekey_RotatingDEKsEncryptsEveryKeyAgainAndKeepsTheKeysThemselves(t *testing.T) {
	w := newRekeyWorld(t)
	token, err := signWith(w.oldNode, model.AlgEdDSA)
	require.NoError(t, err)
	w.rotateKeys(w.oldNode) // the tenant has keys that sign and keys that were demoted
	rowsBefore := w.rows(w.tenant.ID)
	require.Len(t, rowsBefore, 2*keysPerTenant)
	wrappedBefore, _ := w.storedDEK(w.tenant.ID)

	report := w.apply(port.RekeyOptions{RotateDEKs: true})

	require.Zero(t, report.Failed())
	result := resultOf(t, report, rekeyDomain)
	assert.True(t, result.DEKRotated)
	assert.Equal(t, 2*keysPerTenant, result.KeysResealed, "the demoted keys are encrypted again too, not only the ones that sign")
	wrappedAfter, _ := w.storedDEK(w.tenant.ID)
	assert.NotEqual(t, wrappedBefore, wrappedAfter)
	rowsAfter := w.rows(w.tenant.ID)
	assert.ElementsMatch(t, kidsOfRows(rowsBefore), kidsOfRows(rowsAfter), "the same keys, none added or lost")
	for i := range rowsAfter {
		assert.NotEqual(t, rowsBefore[i].RawEncryptedPrivateKey, rowsAfter[i].RawEncryptedPrivateKey, "%s is encrypted again", rowsAfter[i].Kid)
	}

	newOnly := w.node(rekeyNewKey, "")
	_, err = newOnly.VerifyToken(token)
	assert.NoError(t, err, "a token signed before the rotation verifies: the signing keys did not change")
	signed, err := signWith(newOnly, model.AlgRS256)
	require.NoError(t, err)
	_, err = newOnly.VerifyToken(signed)
	assert.NoError(t, err)
}

func TestRekey_TheOldDEKOpensNothingAfterItWasReplaced(t *testing.T) {
	w := newRekeyWorld(t)
	oldWrapped, oldNonce := w.storedDEK(w.tenant.ID)
	oldDEK, err := w.oldNode.decryptDEK(oldWrapped, oldNonce)
	require.NoError(t, err)
	before := w.rows(w.tenant.ID)

	w.apply(port.RekeyOptions{RotateDEKs: true})

	for _, row := range before {
		_, err := w.oldNode.decrypt(w.rowOf(row.Kid).RawEncryptedPrivateKey, oldDEK, w.rowOf(row.Kid).CryptoNonce)
		assert.Error(t, err, "the stolen DEK no longer opens %s", row.Kid)
		_, err = w.oldNode.decrypt(row.RawEncryptedPrivateKey, oldDEK, row.CryptoNonce)
		assert.NoError(t, err, "while it opened the copy that was taken before (what a backup is)")
	}
}

func (w *rekeyWorld) rowOf(kid string) model.SigningKey {
	w.t.Helper()
	for _, r := range w.rows(w.tenant.ID) {
		if r.Kid == kid {
			return r
		}
	}
	require.Failf(w.t, "no such key", "%s", kid)
	return model.SigningKey{}
}

func TestRekey_ADryRunOfADEKRotationReadsEveryKeyAndWritesNothing(t *testing.T) {
	w := newRekeyWorld(t)
	rowsBefore := w.rows(w.tenant.ID)
	wrapped, _ := w.storedDEK(w.tenant.ID)

	report := w.run(port.RekeyOptions{RotateDEKs: true})

	result := resultOf(t, report, rekeyDomain)
	assert.True(t, result.DEKRotated)
	assert.Equal(t, keysPerTenant, result.KeysResealed)
	assert.Equal(t, rowsBefore, w.rows(w.tenant.ID))
	wrappedAfter, _ := w.storedDEK(w.tenant.ID)
	assert.Equal(t, wrapped, wrappedAfter)
}

func TestRekey_ADEKRotationIsDoneEvenWhenTheKeyIsWrappedWithTheCurrentKeyAlready(t *testing.T) {
	w := newRekeyWorld(t)
	w.apply(port.RekeyOptions{})
	wrapped, _ := w.storedDEK(w.tenant.ID)

	report := w.apply(port.RekeyOptions{RotateDEKs: true})

	assert.True(t, resultOf(t, report, rekeyDomain).DEKRotated)
	wrappedAfter, _ := w.storedDEK(w.tenant.ID)
	assert.NotEqual(t, wrapped, wrappedAfter)
}

func TestRekey_AKeyThatCannotBeReadStopsTheRotationOfThatTenantAndChangesNothing(t *testing.T) {
	w := newRekeyWorld(t)
	rows := w.rows(w.tenant.ID)
	rows[0].RawEncryptedPrivateKey = []byte("corrupted")
	broken := &corruptedKeys{Storage: w.store, rows: rows}
	rekeyer := NewRekeyer(w.nodeOver(w.store, rekeyNewKey, testMasterKey), broken)
	wrapped, _ := w.storedDEK(w.tenant.ID)

	report, err := rekeyer.Rekey(context.Background(), port.RekeyOptions{Apply: true, RotateDEKs: true})

	require.NoError(t, err)
	require.Equal(t, 1, report.Failed())
	assert.ErrorIs(t, resultOf(t, report, rekeyDomain).Err, errDecryptKey)
	wrappedAfter, _ := w.storedDEK(w.tenant.ID)
	assert.Equal(t, wrapped, wrappedAfter, "the DEK was not replaced, so the tenant is as readable as before")
	_, err = signWith(w.node(rekeyNewKey, testMasterKey), model.AlgRS256)
	assert.NoError(t, err)
}

// corruptedKeys shows the rekeyer other key rows than the stored ones.
type corruptedKeys struct {
	*memory.Storage
	rows []model.SigningKey
}

func (c *corruptedKeys) GetSigningKeysForRekey(context.Context, uuid.UUID) ([]model.SigningKey, error) {
	return c.rows, nil
}

// published are the key IDs the tenant publishes.
func (w *rekeyWorld) published(node *JWTSigner) []string {
	w.t.Helper()
	jwks, err := node.JWKSForTenant(context.Background(), rekeyDomain, "https")
	require.NoError(w.t, err)
	return kidsOf(jwks)
}

// signingKid is the key ID of the key that signs with an algorithm.
func (w *rekeyWorld) signingKid(node *JWTSigner, alg model.SignatureAlgorithm) string {
	w.t.Helper()
	token, err := signWith(node, alg)
	require.NoError(w.t, err)
	return headerOf(w.t, token)["kid"].(string)
}

// stagedKids are the key IDs of the staged keys of the tenant.
func (w *rekeyWorld) stagedKids() []string {
	var kids []string
	for _, r := range w.rows(w.tenant.ID) {
		if r.State() == model.KeyStaged {
			kids = append(kids, r.Kid)
		}
	}
	return kids
}

func TestRekey_RotatingSigningKeysStagesNewOnesNowWhateverTheAgeOfTheCurrent(t *testing.T) {
	w := newRekeyWorld(t)
	node := w.node(rekeyNewKey, testMasterKey)
	before := w.published(node)
	signedBefore := w.signingKid(node, model.AlgRS256)

	report := w.apply(port.RekeyOptions{RotateSigningKeys: true})

	require.Zero(t, report.Failed())
	assert.Equal(t, keysPerTenant, resultOf(t, report, rekeyDomain).KeysStaged)
	assert.Len(t, w.rows(w.tenant.ID), 2*keysPerTenant, "the keys were a minute old: no schedule would have staged them")
	assert.Equal(t, signedBefore, w.signingKid(node, model.AlgRS256), "they do not sign yet: clients may hold a copy of the published keys")

	_, err := node.MaintainKeys(context.Background(), testPolicy)
	require.NoError(t, err)
	assert.Len(t, w.published(node), len(before)+keysPerTenant, "the new keys are published at once")

	w.clock.Advance(rekeyLead)
	_, err = node.MaintainKeys(context.Background(), testPolicy)
	require.NoError(t, err)
	assert.NotEqual(t, signedBefore, w.signingKid(node, model.AlgRS256), "after the lead time the new keys sign")
}

func TestRekey_TheNewKeysAreSealedWithTheNewDEKWhenBothAreDoneInOneRun(t *testing.T) {
	w := newRekeyWorld(t)

	report := w.apply(port.RekeyOptions{RotateDEKs: true, RotateSigningKeys: true})

	require.Zero(t, report.Failed())
	result := resultOf(t, report, rekeyDomain)
	assert.True(t, result.DEKRotated)
	assert.Equal(t, keysPerTenant, result.KeysStaged)
	newOnly := w.node(rekeyNewKey, "")
	w.clock.Advance(rekeyLead)
	_, err := newOnly.MaintainKeys(context.Background(), testPolicy)
	require.NoError(t, err)
	_, err = newOnly.JWKSForTenant(context.Background(), rekeyDomain, "https")
	require.NoError(t, err, "every key of the tenant, the staged ones included, opens with the new DEK")
	w.clock.Advance(rekeyLead)
	_, err = newOnly.MaintainKeys(context.Background(), testPolicy)
	require.NoError(t, err)
	_, err = signWith(newOnly, model.AlgEdDSA)
	assert.NoError(t, err)
}

func TestRekey_RotatingSigningKeysAgainReplacesTheKeysStagedBefore(t *testing.T) {
	w := newRekeyWorld(t)
	w.apply(port.RekeyOptions{RotateSigningKeys: true})
	first := w.stagedKids()
	require.Len(t, first, keysPerTenant)
	w.clock.Advance(time.Second) // key IDs carry the time of their creation

	w.apply(port.RekeyOptions{RotateSigningKeys: true})

	second := w.stagedKids()
	assert.Len(t, second, keysPerTenant, "still one staged key per algorithm")
	assert.NotEqual(t, first, second, "and they are new ones")
	assert.Len(t, w.rows(w.tenant.ID), 2*keysPerTenant)
}

func TestRekey_RotatingSigningKeysNeedsALeadTime(t *testing.T) {
	w := newRekeyWorld(t)

	_, err := w.rekeyer.Rekey(context.Background(), port.RekeyOptions{Apply: true, RotateSigningKeys: true})

	require.Error(t, err)
	assert.Len(t, w.rows(w.tenant.ID), keysPerTenant, "nothing was staged")
}

func TestRekey_RetiringDemotedKeysStopsThemFromVerifyingAtOnce(t *testing.T) {
	w := newRekeyWorld(t)
	node := w.node(rekeyNewKey, testMasterKey)
	old, err := signWith(node, model.AlgRS256)
	require.NoError(t, err)
	w.rotateKeys(node)
	fresh, err := signWith(node, model.AlgRS256)
	require.NoError(t, err)
	_, err = node.VerifyToken(old)
	require.NoError(t, err, "a demoted key verifies for the retention, which is three days")

	dry := w.run(port.RekeyOptions{RetireDemoted: true})
	assert.Equal(t, int64(keysPerTenant), resultOf(t, dry, rekeyDomain).KeysRetired, "a dry run counts them")
	assert.Len(t, w.rows(w.tenant.ID), 2*keysPerTenant, "and retires none")

	report := w.apply(port.RekeyOptions{RetireDemoted: true})

	require.Zero(t, report.Failed())
	assert.Equal(t, int64(keysPerTenant), resultOf(t, report, rekeyDomain).KeysRetired)
	_, err = node.MaintainKeys(context.Background(), testPolicy)
	require.NoError(t, err, "a node drops them from memory on its next maintenance")
	_, err = node.VerifyToken(old)
	assert.Error(t, err, "a token signed by a retired key is refused")
	_, err = node.VerifyToken(fresh)
	assert.NoError(t, err, "and one signed by the key that signs is not")
}

func TestRekey_RetiringNeverTouchesTheKeysThatSignOrAreStaged(t *testing.T) {
	w := newRekeyWorld(t)
	w.apply(port.RekeyOptions{RotateSigningKeys: true})

	report := w.apply(port.RekeyOptions{RetireDemoted: true})

	assert.Zero(t, resultOf(t, report, rekeyDomain).KeysRetired)
	assert.Len(t, w.rows(w.tenant.ID), 2*keysPerTenant)
}

func TestRekey_ATenantIsSelectedByDomain(t *testing.T) {
	w := newRekeyWorld(t)
	other := w.addTenant("other.example.com")
	_, err := w.oldNode.JWKSForTenant(context.Background(), other.Domain, "https")
	require.NoError(t, err)

	report := w.apply(port.RekeyOptions{Tenant: "OTHER.example.com"})

	require.Len(t, report.Tenants, 1)
	assert.Equal(t, other.Domain, report.Tenants[0].Domain)
	assert.True(t, report.Tenants[0].Rewrapped)
	_, err = signWith(w.node(rekeyNewKey, ""), model.AlgRS256)
	assert.Error(t, err, "the other tenant is still wrapped with the old key")

	_, err = w.rekeyer.Rekey(context.Background(), port.RekeyOptions{Tenant: "nobody.example.com"})
	assert.Error(t, err)
}

func TestRekey_ATenantWithoutKeysIsLeftAlone(t *testing.T) {
	w := newRekeyWorld(t)
	fresh := w.addTenant("fresh.example.com")

	report := w.apply(port.RekeyOptions{RotateDEKs: true, RotateSigningKeys: true})

	result := resultOf(t, report, fresh.Domain)
	assert.NoError(t, result.Err)
	assert.False(t, result.Changed())
	assert.Contains(t, result.Note, "no keys")
}

// stagingRacer replaces the DEK of the tenant right before the rekeyer stores its keys, once: another writer got there
// between the read of the DEK and the write.
type stagingRacer struct {
	*memory.Storage
	replace func()
	done    bool
}

func (s *stagingRacer) ReplaceStagedSigningKeys(ctx context.Context, tenantID uuid.UUID, keys []model.SigningKey) error {
	if !s.done {
		s.done = true
		s.replace()
	}
	return s.Storage.ReplaceStagedSigningKeys(ctx, tenantID, keys)
}

func TestRekey_KeysSealedWithAReplacedDEKAreNeverStored(t *testing.T) {
	w := newRekeyWorld(t)
	racer := &stagingRacer{Storage: w.store}
	racer.replace = func() {
		wrapped, nonce, err := w.oldNode.encryptDEK(make([]byte, 32))
		require.NoError(t, err)
		_, oldNonce := w.storedDEK(w.tenant.ID)
		require.NoError(t, w.store.RewrapTenantDEK(context.Background(), w.tenant.ID, oldNonce, wrapped, nonce))
	}
	rekeyer := NewRekeyer(w.oldNode, racer)

	report, err := rekeyer.Rekey(context.Background(), port.RekeyOptions{Apply: true, RotateSigningKeys: true, LeadTime: rekeyLead})

	require.NoError(t, err)
	assert.Zero(t, report.Failed(), "the second attempt read the new wrapped DEK and went on")
	assert.Equal(t, keysPerTenant, resultOf(t, report, rekeyDomain).KeysStaged)
	for _, k := range w.rows(w.tenant.ID) {
		assert.Empty(t, k.SealedUnder, "storage keeps no bookkeeping on the rows")
	}
}

// A node that stores keys sealed with the DEK it read before a replacement is refused, and the keys it made are not
// stored: nothing could open them.
func TestRekey_StorageRefusesKeysSealedWithAReplacedDEK(t *testing.T) {
	w := newRekeyWorld(t)
	_, staleNonce := w.storedDEK(w.tenant.ID)
	stale := model.SigningKey{Kid: "stale", Algorithm: "RS256", RawEncryptedPrivateKey: []byte("x"), CryptoNonce: []byte("n"), SealedUnder: staleNonce}
	w.apply(port.RekeyOptions{RotateDEKs: true})

	stage := w.store.StageSigningKeys(context.Background(), w.tenant.ID, []model.SigningKey{stale})
	replace := w.store.ReplaceStagedSigningKeys(context.Background(), w.tenant.ID, []model.SigningKey{stale})

	assert.ErrorIs(t, stage, port.ErrDEKChanged)
	assert.ErrorIs(t, replace, port.ErrDEKChanged)
	assert.Len(t, w.rows(w.tenant.ID), keysPerTenant, "nothing was stored")
}

func TestRekey_ARotationOfTheDEKRefusesKeysItDidNotSee(t *testing.T) {
	w := newRekeyWorld(t)
	_, nonce := w.storedDEK(w.tenant.ID)
	seen := w.rows(w.tenant.ID)[:keysPerTenant-1] // a key was stored after the rows were read

	err := w.store.ReplaceTenantDEK(context.Background(), w.tenant.ID, nonce, []byte("wrapped"), []byte("nonce"), seen)

	assert.ErrorIs(t, err, port.ErrDEKChanged)
	_, nonceAfter := w.storedDEK(w.tenant.ID)
	assert.Equal(t, nonce, nonceAfter, "the DEK was not replaced")
}

// A node that has its keys in memory keeps signing through a replacement, and a node that loads them after it reads the
// new ones.
func TestRekey_NodesKeepWorkingThroughAReplacementOfTheDEK(t *testing.T) {
	w := newRekeyWorld(t)
	running := w.node(rekeyNewKey, testMasterKey)
	_, err := signWith(running, model.AlgRS256)
	require.NoError(t, err)

	w.apply(port.RekeyOptions{RotateDEKs: true, RotateSigningKeys: true})

	_, err = signWith(running, model.AlgRS256)
	assert.NoError(t, err, "the node that had loaded its keys is not disturbed")
	w.clock.Advance(rekeyLead)
	_, err = running.MaintainKeys(context.Background(), testPolicy)
	require.NoError(t, err, "its maintenance reads the replaced DEK and the keys encrypted with it")
	assert.NotEmpty(t, w.signingKid(running, model.AlgRS256))
	_, err = signWith(w.node(rekeyNewKey, ""), model.AlgES256)
	assert.NoError(t, err, "a node that starts afterwards loads them")
}
