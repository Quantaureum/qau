// Quantaureum Node source, version 1.0.0.
// Package rollup — run-16 regression tests for the L1-height challenge gate.
package rollup

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// elapseChallengeDeadline moves the batch's wall-clock challenge deadline into
// the past so tests exercising the L1-height gate do not wait ChallengePeriod.
func elapseChallengeDeadline(bm *BatchManager, index uint64) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if b, ok := bm.batches[index]; ok && b != nil {
		b.ChallengeDeadline = time.Now().Unix() - 1
	}
}

// TestRun16_FinalizeRequiresWallClockDeadline verifies that an opened
// L1-height gate alone does not finalize a batch: the wall-clock challenge
// deadline must have elapsed too.
func TestRun16_FinalizeRequiresWallClockDeadline(t *testing.T) {
	cfg := DefaultRollupConfig()
	bm := NewBatchManager(cfg, types.Hash{})
	bm.SetL1ChallengeBlocks(100)

	tx := &RollupTransaction{Nonce: 0, From: types.Address{1}, ChainID: cfg.ChainID}
	if err := bm.AddTransaction(tx); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch, err := bm.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}
	if err := bm.SubmitBatch(batch.Index, types.Hash{1}, types.Hash{}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	bm.SetBatchAnchor(batch.Index, 1000)
	bm.SetL1CurrentHeight(1100)

	if err := bm.FinalizeBatch(batch.Index); err != ErrChallengePeriodNotOver {
		t.Fatalf("FinalizeBatch with open L1 gate but live wall-clock deadline: err=%v, want ErrChallengePeriodNotOver", err)
	}
}
