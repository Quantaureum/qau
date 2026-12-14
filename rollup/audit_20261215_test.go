// Quantaureum Node source, version 1.0.0.
package rollup

// Regression tests for 2026-12-15 audit findings in the rollup package:
//   - negative transaction values minted L2 balance in processBatchLocked
//     (totalCost < 0 passed the balance check and Sub credited the sender);
//   - verifyStateTransitionFraud simulated only the offending transaction
//     and compared its root with the whole-batch PostStateRoot, falsely
//     confirming fraud on every honest batch with two or more transactions.

import (
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

func TestAudit_RollupNegativeValueRejected(t *testing.T) {
	cfg := DefaultRollupConfig()
	s := &Sequencer{config: cfg}
	tx := &RollupTransaction{
		Nonce:    0,
		GasPrice: 0,
		GasLimit: 1,
		Value:    big.NewInt(-100),
		From:     types.Address{10},
		ChainID:  cfg.ChainID,
	}
	if err := s.validateTransaction(tx); err == nil {
		t.Fatal("sequencer accepted a negative-value transaction")
	}

	sm := NewStateManager(cfg)
	from := types.Address{10}
	sm.getOrCreateAccount(from)
	sm.accountStates[from].Balance = big.NewInt(0)
	pre := sm.computeStateRoot()
	if _, _, err := sm.ProcessBatch(0, pre, []*RollupTransaction{tx}); err == nil {
		t.Fatal("ProcessBatch accepted a negative-value transaction")
	}
	if bal := sm.GetAccount(from).Balance; bal.Sign() != 0 {
		t.Fatalf("negative-value transaction minted balance: got %s, want 0", bal)
	}
}

func TestAudit_StateTransitionFraudHonestMultiTxBatchRejected(t *testing.T) {
	cfg := DefaultRollupConfig()
	from := types.Address{10}
	to := types.Address{20}

	sm := NewStateManager(cfg)
	sm.getOrCreateAccount(from)
	sm.accountStates[from].Balance = big.NewInt(1_000_000)
	pre0 := sm.computeStateRoot()

	bm := NewBatchManager(cfg, pre0)
	fp := NewFraudProver(cfg, sm)
	fp.SetBatchLookup(bm)
	fp.SetRequireSignatureVerifier(false)
	bm.SetFraudProver(fp)

	t1 := &RollupTransaction{Nonce: 0, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(100), From: from, To: &to}
	t2 := &RollupTransaction{Nonce: 1, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(200), From: from, To: &to}
	if err := bm.AddTransaction(t1); err != nil {
		t.Fatalf("AddTransaction t1: %v", err)
	}
	if err := bm.AddTransaction(t2); err != nil {
		t.Fatalf("AddTransaction t2: %v", err)
	}
	batch, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}
	post, _, err := sm.ProcessBatch(batch.Index, pre0, batch.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch.Index, post, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}

	proof := &FraudProof{
		Type:          FraudProofTypeStateTransition,
		BatchIndex:    batch.Index,
		Challenger:    types.Address{99},
		PreStateRoot:  pre0,
		PostStateRoot: post,
		InvalidTx:     t1,
		ChallengerSig: []byte{0x01},
		Timestamp:     time.Now().Unix(),
	}
	err = fp.SubmitFraudProof(proof)
	if !errors.Is(err, ErrFraudProofInvalid) {
		t.Fatalf("honest multi-tx batch fraud proof: got err=%v, want ErrFraudProofInvalid", err)
	}
	if fp.HasFraudProof(batch.Index) {
		t.Fatal("honest multi-tx batch was marked challenged")
	}
}
