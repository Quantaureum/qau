package rollup

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// TestRun12RestorePreservesFraudProofStateHistory verifies that a restart
// keeps the historical pre-state snapshots needed to challenge an in-window
// batch. Before the run-12 fix RestoreState rebuilt only the latest account
// state, so SimulateBatch failed with ErrInvalidStateTransition for any older
// batch after a restart.
func TestRun12RestorePreservesFraudProofStateHistory(t *testing.T) {
	cfg := DefaultRollupConfig()
	persistence := NewPersistence(db.NewMemDB())

	engine1, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine: %v", err)
	}
	engine1.SetPersistence(persistence)
	engine1.SetRequireTxSig(false)

	sm := engine1.GetStateManager()
	bm := engine1.GetBatchManager()
	fp := engine1.GetFraudProver()
	fp.SetBatchLookup(bm)
	fp.SetRequireSignatureVerifier(false)

	from := types.Address{10}
	to := types.Address{20}
	sm.getOrCreateAccount(from)
	sm.accountStates[from].Balance = new(big.Int).SetInt64(1_000_000)
	pre0 := sm.computeStateRoot()

	// Batch 0: submitted with a tampered PostStateRoot (fraudulent sequencer).
	t1 := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(500),
		From:     from,
		To:       &to,
	}
	bm.AddTransaction(t1)
	b0, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch(0): %v", err)
	}
	post0, _, err := sm.ProcessBatch(b0.Index, pre0, []*RollupTransaction{t1})
	if err != nil {
		t.Fatalf("ProcessBatch(0): %v", err)
	}
	tampered := types.Hash{0xAA, 0xBB}
	if tampered == post0 {
		tampered[0] = 0xDD
	}
	if err := bm.SubmitBatch(b0.Index, tampered, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch(0): %v", err)
	}

	// Batch 1: advances the live state past pre0.
	t2 := &RollupTransaction{
		Nonce:    1,
		GasPrice: 1,
		GasLimit: 21000,
		Value:    big.NewInt(300),
		From:     from,
		To:       &to,
	}
	bm.AddTransaction(t2)
	b1, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch(1): %v", err)
	}
	post1, _, err := sm.ProcessBatch(b1.Index, post0, []*RollupTransaction{t2})
	if err != nil {
		t.Fatalf("ProcessBatch(1): %v", err)
	}
	if err := bm.SubmitBatch(b1.Index, post1, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch(1): %v", err)
	}
	if err := sm.PersistSnapshot(); err != nil {
		t.Fatalf("PersistSnapshot: %v", err)
	}
	if err := bm.PersistMeta(); err != nil {
		t.Fatalf("PersistMeta: %v", err)
	}

	// Simulated restart: a fresh engine restores from the same persistence.
	engine2, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine(restart): %v", err)
	}
	engine2.SetPersistence(persistence)
	engine2.SetRequireTxSig(false)
	if err := engine2.RestoreState(); err != nil {
		t.Fatalf("RestoreState: %v", err)
	}

	simRoot, _, err := engine2.GetStateManager().SimulateBatch(pre0, []*RollupTransaction{t1})
	if err != nil {
		t.Fatalf("SimulateBatch after restart failed for in-window batch: %v", err)
	}
	if simRoot != post0 {
		t.Fatalf("SimulateBatch after restart returned %x, want %x", simRoot, post0)
	}
}
