// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// ─────────────────────────────────────────────────────────────────────────────
// GHSA-gfjj-g22q-2rq8 (QNT-02) — stake/unstake authorization hash field
// binding.
//
// Defect: the v2 authorization digest bound only
// domain|chainID|from|recipient|txType|value|commission|staking-nonce, so a
// relay or proposer could raise tx.GasPrice (the executor credits the
// proposer gasUsed x effectiveGasPrice), inflate tx.GasLimit, corrupt the
// account nonce within the txpool nonce gap, or append a tx.Data tail after
// the user signed.
//
// Fix: the v3 rule binds the canonical gas envelope, the account nonce and
// the exact Data bytes; the RPC gate verifies the fully-constructed
// transaction through the SAME encoding.VerifyTransactionAuthorization the
// L1 block validator runs, and the version dispatch is fail-closed (legacy
// v2 signatures can never verify).
//
// These tests pin the live path end-to-end: sign (v3) → RPC verify → pool,
// plus the per-field tamper negatives and the legacy-digest rejection.
// ─────────────────────────────────────────────────────────────────────────────

// ghsaGfjjAuthFixture carries everything needed to sign and submit one
// stake authorization against the capturing-pool API.
type ghsaGfjjAuthFixture struct {
	kp           *crypto.KeyPair
	api          *API
	pool         *captureTxPool
	state        *mockStateReader
	chainID      uint64
	accountNonce uint64
	amount       *big.Int
	nonce        string // staking auth nonce ("<deadline>:<random>")
	contract     types.Address
}

// newGhsaGfjjFixture wires an API with a funded sender whose committed
// account nonce is 7 (non-zero on purpose: the tamper tests must prove the
// nonce is actually bound, not accidentally absent).
func newGhsaGfjjFixture(t *testing.T) *ghsaGfjjAuthFixture {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pool := &captureTxPool{}
	api := newUnstakeAPI(pool)
	state, ok := api.stateReader.(*mockStateReader)
	if !ok {
		t.Fatalf("stateReader is %T, want *mockStateReader", api.stateReader)
	}
	addr := kp.Public.Address()
	state.balances[addr] = new(big.Int).Mul(big.NewInt(1_000_000), big.NewInt(1e18))
	state.nonces[addr] = 7 // committed account nonce the handler will bind
	return &ghsaGfjjAuthFixture{
		kp:           kp,
		api:          api,
		pool:         pool,
		state:        state,
		chainID:      1668, // newMockChainInfo
		accountNonce: 7,
		amount:       new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18)),
		nonce: fmt.Sprintf("%d:%s", time.Now().Add(5*time.Minute).Unix(),
			"f9478462af1f13c2d1c063050454d55f0befcafe1234567890abcdef01234567"),
		contract: stakingSystemContract(0x01),
	}
}

// signV3Raw returns the raw v3 authorization signature bytes over the
// fixture's fields (gas envelope, account nonce and canonical Data all
// bound), signed by the fixture keypair (== tx.From's address).
func (f *ghsaGfjjAuthFixture) signV3Raw(t *testing.T) []byte {
	t.Helper()
	digest, err := types.ComputeStakeAuthorizationHash(
		f.chainID, f.kp.Public.Address(), f.contract,
		types.StakeAuthTypeStake, f.amount, 1000, f.nonce,
		big.NewInt(int64(types.StakeTxCanonicalGasPriceWei)),
		types.StakeTxCanonicalGasLimit, f.accountNonce,
		types.EncodeStakeAuthData(1000, f.nonce))
	if err != nil {
		t.Fatalf("ComputeStakeAuthorizationHash: %v", err)
	}
	sig, err := f.kp.Private.Sign(digest[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

// signV3 returns the v3 authorization signature over the fixture's fields
// as the hex string the RPC expects.
func (f *ghsaGfjjAuthFixture) signV3(t *testing.T) string {
	t.Helper()
	return "0x" + hex.EncodeToString(f.signV3Raw(t))
}

// submit calls the qau_stake handler with the fixture's fields and the
// supplied signature, returning the handler error (nil on success). The
// return type is deliberately *Error (not error): the handler returns a
// nil *Error on success, and wrapping that in an error interface would
// produce a typed-nil non-nil interface.
func (f *ghsaGfjjAuthFixture) submit(t *testing.T, sig string) *Error {
	t.Helper()
	params, _ := json.Marshal([]any{
		f.kp.Public.Address().ToHexAddress(),
		f.amount.String(),
		float64(1000), // commission
		f.nonce,
		sig,
		"0x" + hex.EncodeToString(f.kp.Public.Bytes()),
	})
	_, rpcErr := f.api.Stake(ctx(), params)
	return rpcErr
}

// capturedTx returns the single tx the handler submitted, failing the test
// otherwise.
func (f *ghsaGfjjAuthFixture) capturedTx(t *testing.T) *encoding.Transaction {
	t.Helper()
	if len(f.pool.captured) != 1 {
		t.Fatalf("captured %d txs, want 1", len(f.pool.captured))
	}
	return f.pool.captured[0]
}

// TestGHSAgfjj_StakeE2EHappyPath pins the full live path: a v3-signed
// authorization is accepted by the RPC gate, and the EXACT transaction the
// node builds (canonical gas envelope, bound account nonce, canonical Data)
// satisfies the same canonical validator every follower runs at the block
// boundary.
func TestGHSAgfjj_StakeE2EHappyPath(t *testing.T) {
	f := newGhsaGfjjFixture(t)
	if err := f.submit(t, f.signV3(t)); err != nil {
		t.Fatalf("Stake returned error: %+v", err)
	}
	tx := f.capturedTx(t)

	if tx.Type != encoding.TxTypeStake {
		t.Fatalf("tx.Type = %v, want TxTypeStake", tx.Type)
	}
	if tx.GasPrice == nil || tx.GasPrice.Cmp(big.NewInt(int64(types.StakeTxCanonicalGasPriceWei))) != 0 {
		t.Fatalf("tx.GasPrice = %v, want %d", tx.GasPrice, types.StakeTxCanonicalGasPriceWei)
	}
	if tx.GasLimit != types.StakeTxCanonicalGasLimit {
		t.Fatalf("tx.GasLimit = %d, want %d", tx.GasLimit, types.StakeTxCanonicalGasLimit)
	}
	if tx.Nonce != f.accountNonce {
		t.Fatalf("tx.Nonce = %d, want %d (account nonce must be bound)", tx.Nonce, f.accountNonce)
	}
	if want := types.EncodeStakeAuthData(1000, f.nonce); string(tx.Data) != string(want) {
		t.Fatalf("tx.Data mismatch: got %x, want %x", tx.Data, want)
	}
	if err := encoding.VerifyTransactionAuthorization(tx); err != nil {
		t.Fatalf("VerifyTransactionAuthorization rejected the qau_stake tx: %v", err)
	}
}

// TestGHSAgfjj_TamperedGasEnvelopeRejected proves the fee-theft vector is
// closed: a relay/proposer raising GasPrice or GasLimit on the submitted tx
// invalidates the authorization.
func TestGHSAgfjj_TamperedGasEnvelopeRejected(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(tx *encoding.Transaction)
	}{
		{"raise gas price", func(tx *encoding.Transaction) { tx.GasPrice = big.NewInt(500) }},
		{"raise gas limit", func(tx *encoding.Transaction) { tx.GasLimit = 1_000_000 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGhsaGfjjFixture(t)
			if err := f.submit(t, f.signV3(t)); err != nil {
				t.Fatalf("Stake returned error: %+v", err)
			}
			tx := f.capturedTx(t)
			c.mutate(tx)
			if err := encoding.VerifyTransactionAuthorization(tx); err == nil {
				t.Fatalf("tampered %s: VerifyTransactionAuthorization accepted the tx; fee/limit tamper must fail closed", c.name)
			}
		})
	}
}

// TestGHSAgfjj_TamperedAccountNonceRejected proves the account nonce is
// bound: corrupting it to a future value (txpool nonce-gap griefing) or to
// zero invalidates the authorization.
func TestGHSAgfjj_TamperedAccountNonceRejected(t *testing.T) {
	cases := []struct {
		name  string
		nonce uint64
	}{
		{"future nonce within gap", 8},
		{"zeroed nonce", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGhsaGfjjFixture(t)
			if err := f.submit(t, f.signV3(t)); err != nil {
				t.Fatalf("Stake returned error: %+v", err)
			}
			tx := f.capturedTx(t)
			tx.Nonce = c.nonce
			if err := encoding.VerifyTransactionAuthorization(tx); err == nil {
				t.Fatalf("tampered account nonce (%s): VerifyTransactionAuthorization accepted the tx", c.name)
			}
		})
	}
}

// TestGHSAgfjj_TamperedDataRejected proves the Data payload is bound
// byte-exact: an appended tail (the advisory's decoder-trailing-bytes hole)
// and an edited nonce byte both fail — the former at the exact-length
// decoder, the latter at the digest.
func TestGHSAgfjj_TamperedDataRejected(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(data []byte) []byte
	}{
		{"append trailing byte", func(data []byte) []byte { return append(append([]byte{}, data...), 0x01) }},
		{"append zero tail", func(data []byte) []byte { return append(append([]byte{}, data...), 0x00) }},
		{"flip commission byte", func(data []byte) []byte {
			out := append([]byte{}, data...)
			out[0] ^= 0x01
			return out
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGhsaGfjjFixture(t)
			if err := f.submit(t, f.signV3(t)); err != nil {
				t.Fatalf("Stake returned error: %+v", err)
			}
			tx := f.capturedTx(t)
			tx.Data = c.mutate(tx.Data)
			if err := encoding.VerifyTransactionAuthorization(tx); err == nil {
				t.Fatalf("tampered Data (%s): VerifyTransactionAuthorization accepted the tx", c.name)
			}
		})
	}
}

// TestGHSAgfjj_LegacyV2DigestRejectedAtRPCGate is the versioning negative:
// a signature made under the LEGACY v2 rule (reconstructed here from the
// pre-fix preimage layout — domain tag, no version byte, no gas/nonce/data
// fields) must be REJECTED by the live RPC gate. This proves there is no
// silent mixed verification: the switch to v3 is fail-closed.
func TestGHSAgfjj_LegacyV2DigestRejectedAtRPCGate(t *testing.T) {
	f := newGhsaGfjjFixture(t)

	// Reconstruct the legacy v2 preimage exactly as the pre-fix
	// ComputeStakeAuthorizationHash built it: length-prefixed
	// "QAU_STAKE_AUTH_V2" domain, chainID, from, recipient, txType, value,
	// commission, staking nonce — no version byte, no gas/nonce/data.
	var buf []byte
	domain := []byte(types.StakeV2Domain)
	buf = append(buf, byte(len(domain)>>8), byte(len(domain)))
	buf = append(buf, domain...)
	var chainBuf [8]byte
	for i := 0; i < 8; i++ {
		chainBuf[i] = byte(f.chainID >> (8 * (7 - i)))
	}
	buf = append(buf, chainBuf[:]...)
	fromAddr := f.kp.Public.Address()
	buf = append(buf, fromAddr[:]...)
	buf = append(buf, f.contract[:]...)
	buf = append(buf, byte(types.StakeAuthTypeStake))
	var valBuf [32]byte
	f.amount.FillBytes(valBuf[:])
	buf = append(buf, valBuf[:]...)
	var comm uint32 = 1000
	buf = append(buf, byte(comm>>24), byte(comm>>16), byte(comm>>8), byte(comm))
	nonceBytes := []byte(f.nonce)
	buf = append(buf, byte(len(nonceBytes)>>8), byte(len(nonceBytes)))
	buf = append(buf, nonceBytes...)
	legacyDigest := types.Keccak256Hash(buf)

	sig, err := f.kp.Private.Sign(legacyDigest[:])
	if err != nil {
		t.Fatalf("Sign legacy digest: %v", err)
	}
	submitErr := f.submit(t, "0x"+hex.EncodeToString(sig))
	if submitErr == nil {
		t.Fatalf("legacy v2 digest accepted by the live RPC gate; version dispatch must fail closed")
	}
	if len(f.pool.captured) != 0 {
		t.Fatalf("legacy v2 digest produced a pooled tx; must be rejected before submission")
	}
}

// TestGHSAgfjj_VerifyStakeTxAuthorizationFromMismatchRejected pins the
// P3-1 defensive binding check (GHSA-gfjj R1 review): the handlers
// constructively guarantee tx.From == the authenticated address, but the
// helper must reject the mismatch outright if a future refactor
// decouples them.
//
// Discrimination self-check: the tx below carries a VALID v3 signature
// over every bound field (same field set as the e2e happy path), so with
// the P3-1 assertion removed from verifyStakeTxAuthorization the whole
// chain passes (deadline OK, VerifyTransactionAuthorization OK) and err
// would be nil — this test then FAILS. It therefore pins the assertion
// itself, not an incidental downstream failure (the first revision of
// this test omitted Signature and died at ErrAuthNoSignature before
// reaching the assertion, which was judged non-discriminating in R2).
func TestGHSAgfjj_VerifyStakeTxAuthorizationFromMismatchRejected(t *testing.T) {
	f := newGhsaGfjjFixture(t)
	tx := &encoding.Transaction{
		Type:      encoding.TxTypeStake,
		Nonce:     f.accountNonce,
		ChainID:   f.chainID,
		From:      f.kp.Public.Address(),
		To:        &f.contract,
		Value:     f.amount,
		Data:      types.EncodeStakeAuthData(1000, f.nonce),
		GasLimit:  types.StakeTxCanonicalGasLimit,
		GasPrice:  big.NewInt(int64(types.StakeTxCanonicalGasPriceWei)),
		PublicKey: f.kp.Public.Bytes(),
		Signature: f.signV3Raw(t),
	}
	other := types.Address{19: 0x99}
	err := f.api.verifyStakeTxAuthorization(tx, other, f.nonce)
	if err == nil {
		t.Fatal("tx.From != authenticated address accepted by verifyStakeTxAuthorization; defensive binding check missing")
	}
	// The failure must be the From-binding assertion itself — not a
	// structural or signature error firing earlier.
	if !strings.Contains(err.Error(), "does not match the authenticated address") {
		t.Fatalf("expected the From-mismatch binding error, got: %v", err)
	}
}
