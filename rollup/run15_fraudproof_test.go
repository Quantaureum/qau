// Quantaureum Node source, version 1.0.0.
package rollup

// run-15 audit regression tests: rollup/fraud-proof-simulation-error-rejected.
//
// A sequencer can submit a batch whose own transactions cannot execute
// (wrong nonce, insufficient balance, unauthorized signature). Re-simulating
// such a batch through StateManager.SimulateBatch returns
// ErrInvalidStateTransition from processBatchLocked. The fraud-proof handlers
// used to translate every simulation error into ErrFraudProofInvalid, so an
// honest challenger's proof was rejected and the invalid batch could finalize
// after the challenge window. The proof roots and anchor are bound to the
// batch before simulation, so an execution failure of the batch's own
// transactions is evidence of fraud, while an unavailable pre-state base
// must still reject the proof.

import (
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// newUnexecutableBatchFixture builds a submitted batch whose single tx has a
// wrong nonce and therefore cannot be applied against the committed pre-state.
// ProcessBatch is deliberately not called: the sequencer published the batch
// without executing it. The returned pre-state root equals the live state.
func newUnexecutableBatchFixture(t *testing.T) (*FraudProver, types.Hash, *Batch, *RollupTransaction) {
	t.Helper()
	cfg := DefaultRollupConfig()
	from := types.Address{0x71}
	to := types.Address{0x72}

	sm := NewStateManager(cfg)
	sm.getOrCreateAccount(from)
	sm.accountStates[from].Balance = new(big.Int).SetInt64(1_000_000)
	pre0 := sm.computeStateRoot()

	bm := NewBatchManager(cfg, pre0)
	fp := NewFraudProver(cfg, sm)
	fp.SetBatchLookup(bm)
	fp.SetRequireSignatureVerifier(false)
	bm.SetFraudProver(fp)

	tx := &RollupTransaction{
		Nonce:    7, // live nonce is 0: execution must fail
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
		ChainID:  1669,
	}
	if err := bm.AddTransaction(tx); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}
	// The sequencer declares a bogus post-state root for the unexecutable
	// batch; that is exactly what an honest challenger disputes.
	claimedPost := types.Hash{0xDE, 0xAD, 0xBE, 0xEF}
	if err := bm.SubmitBatch(batch.Index, claimedPost, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	return fp, pre0, batch, tx
}

func TestRun15FraudProof_InvalidBatchExecutionAcceptedAsFraud(t *testing.T) {
	fp, pre, batch, _ := newUnexecutableBatchFixture(t)
	proof := &FraudProof{
		Type:          FraudProofTypeInvalidBatch,
		BatchIndex:    batch.Index,
		Challenger:    types.Address{0x99},
		PreStateRoot:  pre,
		PostStateRoot: batch.PostStateRoot,
		ChallengerSig: []byte{0x01},
		Timestamp:     time.Now().Unix(),
	}
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("invalid-batch challenge to an unexecutable batch was rejected: %v", err)
	}
	if !fp.HasFraudProof(batch.Index) {
		t.Fatal("accepted invalid-batch fraud proof was not registered")
	}
}

func TestRun15FraudProof_StateTransitionExecutionAcceptedAsFraud(t *testing.T) {
	fp, pre, batch, tx := newUnexecutableBatchFixture(t)
	proof := &FraudProof{
		Type:          FraudProofTypeStateTransition,
		BatchIndex:    batch.Index,
		Challenger:    types.Address{0x99},
		PreStateRoot:  pre,
		PostStateRoot: batch.PostStateRoot,
		InvalidTx:     rpcShapedTxCopy(tx),
		ChallengerSig: []byte{0x01},
		Timestamp:     time.Now().Unix(),
	}
	if err := fp.SubmitFraudProof(proof); err != nil {
		t.Fatalf("state-transition challenge to an unexecutable batch was rejected: %v", err)
	}
	if !fp.HasFraudProof(batch.Index) {
		t.Fatal("accepted state-transition fraud proof was not registered")
	}
}

// TestRun15FraudProof_UnavailableSimulationBaseStillRejected pins the other
// side of the distinction: when the node has no state snapshot for the
// batch's pre-state root, a simulation error is not evidence of fraud and the
// proof must remain rejected.
func TestRun15FraudProof_UnavailableSimulationBaseStillRejected(t *testing.T) {
	cfg := DefaultRollupConfig()
	from := types.Address{0x81}
	to := types.Address{0x82}

	// A StateManager at a different state root with no archived snapshot for
	// the batch's pre-state root.
	otherSM := NewStateManager(cfg)
	otherSM.getOrCreateAccount(types.Address{0x83})
	otherSM.accountStates[types.Address{0x83}].Balance = new(big.Int).SetInt64(1)

	pre0 := types.Hash{0x12, 0x34}
	bm := NewBatchManager(cfg, pre0)
	fp := NewFraudProver(cfg, otherSM)
	fp.SetBatchLookup(bm)
	fp.SetRequireSignatureVerifier(false)
	bm.SetFraudProver(fp)

	tx := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(1),
		From:     from,
		To:       &to,
		ChainID:  1669,
	}
	if err := bm.AddTransaction(tx); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch.Index, types.Hash{0xAA}, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}

	proof := &FraudProof{
		Type:          FraudProofTypeInvalidBatch,
		BatchIndex:    batch.Index,
		Challenger:    types.Address{0x99},
		PreStateRoot:  pre0,
		PostStateRoot: batch.PostStateRoot,
		ChallengerSig: []byte{0x01},
		Timestamp:     time.Now().Unix(),
	}
	if err := fp.SubmitFraudProof(proof); err != ErrFraudProofInvalid {
		t.Fatalf("proof with unavailable simulation base: expected ErrFraudProofInvalid, got %v", err)
	}
	if fp.HasFraudProof(batch.Index) {
		t.Fatal("proof with unavailable simulation base was registered")
	}
}
