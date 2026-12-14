// GHSA-4377-rcmf-fqfj regression tests.
//
// Defect class: the block producer drops the receipt of a zero-gas
// pre-execution failure (R37-FIX drop site in buildBlock) but used to leave
// the transaction in the block body. The header ReceiptRoot was computed over
// the collected receipts only, so a peer re-executing the block body derived
// one receipt per body transaction and rejected the receipt-root mismatch —
// two affordable transfers from one account (their combined cost exceeding
// the balance) were enough to make an honest proposer publish an
// unreproducible block on every slot (liveness griefing).
//
// The fix trims the block body to exactly the executed set: a zero-gas
// failure mutates no state (every GasUsed==0 path in TxExecutor.Execute
// returns before any balance/nonce change), so removing the transaction keeps
// the peer replay byte-reproducible. The gas-limit break in the same loop
// joins the invariant: transactions past the break point were never executed
// and must not appear in the body.
//
// Peer acceptance is asserted through the REAL validator path
// (Syncer.applyBlockInternal, strict), mirroring m4_replay_basefee_test.go:
// the peer executes the received body, verifies header.GasUsed against the
// computed sum, recomputes the receipt root and the state root, and rejects
// on any mismatch.
package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

const (
	g4377ChainID   = uint64(1337)
	g4377GasLimit  = uint64(30_000_000)
	g4377GasPrice  = int64(1) // 1 wei: exact arithmetic on small balances
	g4377TxGas     = uint64(21_000)
	g4377Slot      = uint64(1)
	g4377ParentHgt = uint64(0)
)

// g4377Actor is a funded sender with its own Dilithium3 keypair.
type g4377Actor struct {
	kp   *crypto.KeyPair
	addr types.Address
}

func g4377NewActor(t *testing.T, balance int64) g4377Actor {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	return g4377Actor{kp: kp, addr: kp.Public.Address()}
}

// g4377SignedTransfer builds a signed plain transfer from the actor.
func g4377SignedTransfer(t *testing.T, a g4377Actor, nonce uint64, to types.Address, value int64) *encoding.Transaction {
	t.Helper()
	tx := &encoding.Transaction{
		Type:      encoding.TxTypeTransfer,
		Nonce:     nonce,
		ChainID:   g4377ChainID,
		From:      a.addr,
		To:        &to,
		Value:     big.NewInt(value),
		GasLimit:  g4377TxGas,
		GasPrice:  big.NewInt(g4377GasPrice),
		PublicKey: a.kp.Public.Bytes(),
	}
	hash, err := tx.SigningHash()
	if err != nil {
		t.Fatalf("signing hash: %v", err)
	}
	sig, err := crypto.Sign(a.kp.Private, hash[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tx.Signature = sig
	return tx
}

// g4377Seed returns a seeding function fixing the given actor balances.
func g4377Seed(balances map[types.Address]int64) func(*state.StateDB) {
	return func(sdb *state.StateDB) {
		for addr, bal := range balances {
			sdb.SetBalance(addr, big.NewInt(bal))
		}
	}
}

// g4377Produce runs the REAL producer path over txs with the given gas limit.
func g4377Produce(t *testing.T, txs []*encoding.Transaction, seed func(*state.StateDB), maxGasLimit uint64) *encoding.Block {
	t.Helper()
	prodState := state.NewStateDB(db.NewMemDB())
	seed(prodState)
	bp := &BlockProducer{
		node: &Node{
			config:       &Config{Name: "g4377-producer", MaxGasLimit: maxGasLimit},
			chainID:      g4377ChainID,
			receiptCache: make(map[types.Hash]uint64),
		},
		validatorAddr: types.Address{0xCC},
	}
	parent := &encoding.Block{Header: &encoding.BlockHeader{
		Height:   g4377ParentHgt,
		GasLimit: maxGasLimit,
	}}
	blk := bp.buildBlock(g4377Slot, g4377ParentHgt, types.Hash{}, txs, &blockBuildState{stateDB: prodState, parentBlock: parent})
	if blk == nil {
		t.Fatal("producer did not build a block")
	}
	return blk
}

// g4377ApplyAsPeer applies blk through the REAL syncer validator path on a
// fresh state seeded identically to the producer's. A nil error means the
// peer accepted the block (gas total, receipt root and state root all
// reproduced).
func g4377ApplyAsPeer(t *testing.T, blk *encoding.Block, seed func(*state.StateDB), gasLimit uint64) error {
	t.Helper()
	peerSDB := state.NewStateDB(db.NewMemDB())
	seed(peerSDB)
	bv := core.NewBlockValidator(g4377ChainID, gasLimit)
	bv.SetDevMode(true)
	s := NewSyncer(nil, block.NewBlockStore(db.NewMemDB()), peerSDB, bv, g4377ChainID)
	return s.applyBlockInternal(blk, false)
}

var g4377Sink = types.Address{19: 0x88}

// TestGHSA4377_ZeroGasFailureTrimmedFromBodyPeerReplayAccepts pins the fix:
// a second transfer whose upfront gas no longer fits the sender's balance
// fails pre-execution (zero gas), its receipt is dropped, and the FIXED
// producer must also trim it from the block body so the peer's re-execution
// of the body reproduces the receipt root and accepts the block. Pre-fix the
// body kept the transaction, the header root covered one receipt while the
// peer derived two, and the block was rejected (receipt-root mismatch).
func TestGHSA4377_ZeroGasFailureTrimmedFromBodyPeerReplayAccepts(t *testing.T) {
	sender := g4377NewActor(t, 0)
	seed := g4377Seed(map[types.Address]int64{sender.addr: 100_000})
	// tx0: cost 70_000 value + 21_000 gas = 91_000 -> 9_000 left.
	tx0 := g4377SignedTransfer(t, sender, 0, g4377Sink, 70_000)
	// tx1: upfront gas 21_000 > 9_000 -> zero-gas pre-execution failure.
	tx1 := g4377SignedTransfer(t, sender, 1, g4377Sink, 1_000)

	blk := g4377Produce(t, []*encoding.Transaction{tx0, tx1}, seed, g4377GasLimit)

	// Peer acceptance first: pre-fix this fails with the exact advisory
	// symptom (peer receipt-root mismatch), post-fix the block is accepted.
	if err := g4377ApplyAsPeer(t, blk, seed, g4377GasLimit); err != nil {
		t.Fatalf("peer rejected the produced block: %v", err)
	}
	if got := len(blk.Transactions); got != 1 {
		t.Fatalf("GHSA-4377 NOT FIXED: block body keeps %d transactions (want 1) — "+
			"the dropped-receipt transaction is still in the body", got)
	}
	if blk.Transactions[0].Hash() != tx0.Hash() {
		t.Fatal("body[0] is not the successful transaction")
	}
	if blk.Header.GasUsed != g4377TxGas {
		t.Fatalf("header GasUsed = %d, want %d", blk.Header.GasUsed, g4377TxGas)
	}
}

// TestGHSA4377_NonZeroGasFailureReceiptKeptBaselineUnchanged pins the
// baseline: a transaction that EXECUTES but fails (Status=0 with real gas,
// here value > balance after the upfront gas deduction) keeps its receipt
// AND its place in the body on both sides — the fix must not touch the
// non-zero-gas failure path (a separate advisory's territory).
func TestGHSA4377_NonZeroGasFailureReceiptKeptBaselineUnchanged(t *testing.T) {
	sender := g4377NewActor(t, 0)
	seed := g4377Seed(map[types.Address]int64{sender.addr: 41_000})
	// Upfront gas 21_000 <= 41_000 (deducted), then value 25_000 > 20_000
	// remaining -> execution failure with GasUsed=21_000, Status=0.
	tx := g4377SignedTransfer(t, sender, 0, g4377Sink, 25_000)

	blk := g4377Produce(t, []*encoding.Transaction{tx}, seed, g4377GasLimit)

	if got := len(blk.Transactions); got != 1 {
		t.Fatalf("non-zero-gas failure must stay in the body, got %d transactions", got)
	}
	if blk.Header.GasUsed != g4377TxGas {
		t.Fatalf("header GasUsed = %d, want %d (failed execution still burns gas)", blk.Header.GasUsed, g4377TxGas)
	}
	if err := g4377ApplyAsPeer(t, blk, seed, g4377GasLimit); err != nil {
		t.Fatalf("peer rejected the produced block: %v", err)
	}
}

// TestGHSA4377_MixedSuccessAndFailureRootReproducible covers the mixed case:
// success + zero-gas failure (trimmed) + non-zero-gas failure (kept) across
// interleaved senders. The body must be exactly the surviving set and the
// peer must reproduce root, gas total and state.
func TestGHSA4377_MixedSuccessAndFailureRootReproducible(t *testing.T) {
	a := g4377NewActor(t, 0)
	b := g4377NewActor(t, 0)
	c := g4377NewActor(t, 0)
	seed := g4377Seed(map[types.Address]int64{
		a.addr: 100_000, // a0 ok -> 9_000 left; a1 zero-gas failure (dropped)
		b.addr: 41_000,  // b0 executes, fails with gas (kept)
		c.addr: 50_000,  // c0 ok (kept)
	})
	txA0 := g4377SignedTransfer(t, a, 0, g4377Sink, 70_000)
	txA1 := g4377SignedTransfer(t, a, 1, g4377Sink, 1_000)
	txB0 := g4377SignedTransfer(t, b, 0, g4377Sink, 25_000)
	txC0 := g4377SignedTransfer(t, c, 0, g4377Sink, 5_000)

	blk := g4377Produce(t, []*encoding.Transaction{txA0, txA1, txB0, txC0}, seed, g4377GasLimit)

	// Peer acceptance first (see the zero-gas test above).
	if err := g4377ApplyAsPeer(t, blk, seed, g4377GasLimit); err != nil {
		t.Fatalf("peer rejected the produced block: %v", err)
	}
	want := []*encoding.Transaction{txA0, txB0, txC0}
	if got := len(blk.Transactions); got != len(want) {
		t.Fatalf("GHSA-4377 NOT FIXED: body has %d transactions, want %d", got, len(want))
	}
	for i, w := range want {
		if blk.Transactions[i].Hash() != w.Hash() {
			t.Fatalf("body[%d] hash mismatch: order must preserve execution order", i)
		}
	}
	if blk.Header.GasUsed != 3*g4377TxGas {
		t.Fatalf("header GasUsed = %d, want %d", blk.Header.GasUsed, 3*g4377TxGas)
	}
}

// TestGHSA4377_GasLimitBreakTrimsUnexecutedTxs pins the boundary case: when
// the per-block gas limit stops the execution loop early, the transactions
// past the break point were never executed and must not appear in the body
// (previously they stayed in txs — the same unreproducible-header shape).
func TestGHSA4377_GasLimitBreakTrimsUnexecutedTxs(t *testing.T) {
	const smallGasLimit = uint64(50_000) // fits exactly two 21_000-gas txs
	d := g4377NewActor(t, 0)
	e := g4377NewActor(t, 0)
	f := g4377NewActor(t, 0)
	seed := g4377Seed(map[types.Address]int64{
		d.addr: 100_000,
		e.addr: 100_000,
		f.addr: 100_000,
	})
	txD := g4377SignedTransfer(t, d, 0, g4377Sink, 1_000)
	txE := g4377SignedTransfer(t, e, 0, g4377Sink, 1_000)
	// 42_000 + 21_000 > 50_000 -> the loop breaks before executing txF.
	txF := g4377SignedTransfer(t, f, 0, g4377Sink, 1_000)

	blk := g4377Produce(t, []*encoding.Transaction{txD, txE, txF}, seed, smallGasLimit)

	// Peer acceptance first (see the zero-gas test above).
	if err := g4377ApplyAsPeer(t, blk, seed, smallGasLimit); err != nil {
		t.Fatalf("peer rejected the produced block: %v", err)
	}
	if got := len(blk.Transactions); got != 2 {
		t.Fatalf("GHSA-4377 NOT FIXED: gas-limit break left %d transactions in the body (want 2)", got)
	}
	for i, w := range []*encoding.Transaction{txD, txE} {
		if blk.Transactions[i].Hash() != w.Hash() {
			t.Fatalf("body[%d] hash mismatch", i)
		}
	}
	if blk.Header.GasUsed != 2*g4377TxGas {
		t.Fatalf("header GasUsed = %d, want %d", blk.Header.GasUsed, 2*g4377TxGas)
	}
}

// TestGHSA4377_AllDroppedBlockSubjectToR136SelfCheck pins the interaction
// with the R136 proposer root self-check: after the fix, a block whose
// selected transactions were ALL dropped as zero-gas pre-execution failures
// is semantically empty (zero state delta), so under the armed gate a
// diverged producer is caught on it exactly like on an empty block. The
// fixture reuses the R136 divergent-build harness with an unfunded sender.
func TestGHSA4377_AllDroppedBlockSubjectToR136SelfCheck(t *testing.T) {
	SetProposerRootSelfCheckActivation(1)
	defer SetProposerRootSelfCheckActivation(0)

	buildSDB, parentBlock, _, _ := r98DivergentFixture(t)
	bp := r98TestProducer(newStateTrust())
	buildState := &blockBuildState{stateDB: buildSDB, parentBlock: parentBlock}

	// Unfunded sender: the transfer fails pre-execution (insufficient balance
	// for the upfront gas, zero gas) and is trimmed from the body.
	to := types.Address{0xbb}
	tx := &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     types.Address{0x77},
		To:       &to,
		Value:    big.NewInt(1),
		Nonce:    0,
		GasLimit: 21000,
		GasPrice: big.NewInt(1),
		ChainID:  1337,
	}
	if blk := bp.buildBlock(37, 10, types.Hash{}, []*encoding.Transaction{tx}, buildState); blk != nil {
		t.Fatal("GHSA-4377/R136 interaction broken: an all-dropped block is semantically empty " +
			"and must be subject to the armed self-check (divergent build state must be discarded)")
	}
	if bp.node.stateTrust.derivationDiverged == "" {
		t.Fatal("the derivation-divergence flag was not raised for the discarded all-dropped block")
	}
}

// TestGHSA4377_NilBuildStateWithTxsFailsClosed pins the R1-review
// hardening: a transaction-carrying build with NO isolated build state is an
// unsupported configuration (both production call sites guarantee a non-nil
// stateDB — they skip the slot when CopyForBuild fails). Under it the
// transactions could never execute and the body could not equal the executed
// set the header commits receipts for, so the producer must refuse to build
// (nil block, slot abandoned) instead of stamping an unverifiable header.
func TestGHSA4377_NilBuildStateWithTxsFailsClosed(t *testing.T) {
	sender := g4377NewActor(t, 0)
	tx := g4377SignedTransfer(t, sender, 0, g4377Sink, 1_000)

	bp := &BlockProducer{
		node: &Node{
			config:       &Config{Name: "g4377-producer", MaxGasLimit: g4377GasLimit},
			chainID:      g4377ChainID,
			receiptCache: make(map[types.Hash]uint64),
		},
		validatorAddr: types.Address{0xCC},
	}
	parent := &encoding.Block{Header: &encoding.BlockHeader{
		Height:   g4377ParentHgt,
		GasLimit: g4377GasLimit,
	}}
	blk := bp.buildBlock(g4377Slot, g4377ParentHgt, types.Hash{}, []*encoding.Transaction{tx}, &blockBuildState{stateDB: nil, parentBlock: parent})
	if blk != nil {
		t.Fatal("GHSA-4377 R1 hardening broken: a tx-carrying build with a nil build state " +
			"must be refused (fail-closed), not produced with an unreproducible body")
	}
}

// TestGHSA4377_ReceiptCacheLazyInitNoPanic pins the R1 receipt-cache
// hardening: a producer Node WITHOUT the constructor-initialized receipt
// cache executes a successful transfer without panicking — the lazy-init
// guard creates the map on the write path and the executed transaction's
// gas lands in it. (Production semantics mirror: Node.initState/NewNode
// always initialize the cache; only fixtures may omit it.)
func TestGHSA4377_ReceiptCacheLazyInitNoPanic(t *testing.T) {
	sender := g4377NewActor(t, 0)
	tx := g4377SignedTransfer(t, sender, 0, g4377Sink, 1_000)

	bp := &BlockProducer{
		node: &Node{ // deliberately no receiptCache map — the guard must create it
			config:  &Config{Name: "g4377-producer", MaxGasLimit: g4377GasLimit},
			chainID: g4377ChainID,
		},
		validatorAddr: types.Address{0xCC},
	}
	parent := &encoding.Block{Header: &encoding.BlockHeader{
		Height:   g4377ParentHgt,
		GasLimit: g4377GasLimit,
	}}
	prodState := state.NewStateDB(db.NewMemDB())
	prodState.SetBalance(sender.addr, big.NewInt(100_000))
	blk := bp.buildBlock(g4377Slot, g4377ParentHgt, types.Hash{}, []*encoding.Transaction{tx}, &blockBuildState{stateDB: prodState, parentBlock: parent})
	if blk == nil {
		t.Fatal("buildBlock returned nil for a healthy tx-carrying build")
	}
	bp.node.receiptCacheMu.Lock()
	_, cached := bp.node.receiptCache[tx.Hash()]
	bp.node.receiptCacheMu.Unlock()
	if !cached {
		t.Fatal("receipt-cache lazy-init did not populate the map with the executed tx gas")
	}
}
