// Quantaureum Node source, version 1.0.0.
package rollup

// Regression test for run-09 audit finding:
// rollup/l1-anchor/batch-submit-height-not-persisted.
//
// A batch is persisted at SubmitBatch time with SubmitHeight=0; anchorBatch
// then updates SubmitHeight in memory only. On restart the restored batch
// still has SubmitHeight=0, so FinalizeBatch refuses it forever when the L1
// challenge gate is active. The fix persists the batch again after anchoring.

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

func TestRun09_BatchSubmitHeightPersistedAcrossRestart(t *testing.T) {
	cfg := DefaultRollupConfig()
	cfg.BlockTime = 100 * time.Millisecond
	cfg.MinTxPerBatch = 1

	dir := filepath.Join(t.TempDir(), "rollup")

	db1, err := db.NewBoltDB(dir)
	if err != nil {
		t.Fatalf("NewBoltDB(1): %v", err)
	}

	engine1, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine(1): %v", err)
	}
	engine1.SetPersistence(NewPersistence(db1))
	engine1.SetL1Anchor(NewMemoryL1Anchor(10))
	engine1.SetRequireTxSig(false)

	bm1 := engine1.GetBatchManager()
	tx := &RollupTransaction{
		Nonce:    0,
		GasPrice: 1,
		GasLimit: 21000,
		From:     types.Address{1},
		ChainID:  cfg.ChainID,
	}
	if err := bm1.AddTransaction(tx); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch, err := bm1.BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}
	if err := bm1.SubmitBatch(batch.Index, types.Hash{0x01}, types.Hash{0x02}); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}

	// Mirror the engine path: persist after SubmitBatch, then anchor.
	engine1.persistStateAfterBatch(batch)
	engine1.anchorBatch(batch)

	if batch.SubmitHeight == 0 {
		t.Fatalf("expected anchorBatch to set a non-zero SubmitHeight in memory")
	}
	submitHeight := batch.SubmitHeight

	if err := db1.Close(); err != nil {
		t.Fatalf("Close(1): %v", err)
	}

	db2, err := db.NewBoltDB(dir)
	if err != nil {
		t.Fatalf("NewBoltDB(2): %v", err)
	}
	defer db2.Close()

	engine2, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine(2): %v", err)
	}
	engine2.SetPersistence(NewPersistence(db2))
	engine2.SetL1Anchor(NewMemoryL1Anchor(10))
	engine2.SetRequireTxSig(false)

	if err := engine2.RestoreState(); err != nil {
		t.Fatalf("RestoreState: %v", err)
	}

	bm2 := engine2.GetBatchManager()
	restored, err := bm2.GetBatch(batch.Index)
	if err != nil {
		t.Fatalf("GetBatch after restore: %v", err)
	}
	if restored.SubmitHeight != submitHeight {
		t.Fatalf("SubmitHeight not persisted across restart: got %d, want %d", restored.SubmitHeight, submitHeight)
	}

	bm2.SetL1ChallengeBlocks(10)
	bm2.SetL1CurrentHeight(submitHeight + 10)
	elapseChallengeDeadline(bm2, batch.Index)
	if err := bm2.FinalizeBatch(batch.Index); err != nil {
		t.Fatalf("FinalizeBatch after restart failed: %v", err)
	}
}
