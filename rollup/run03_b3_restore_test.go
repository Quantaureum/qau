// Quantaureum Node source, version 1.0.0.
// Run-03 b3-qau-cons-rollup regression test.
package rollup

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// TestRun03B3_RestoreStateMissingSnapshotFailClosed verifies that a restart
// with persisted batches/meta but no state snapshot refuses to start instead
// of resuming from an empty L2 state.
func TestRun03B3_RestoreStateMissingSnapshotFailClosed(t *testing.T) {
	dir := newTestDBDir(t)
	database, cleanup := newTestDBAtDir(t, dir)
	defer cleanup()
	persistence := NewPersistence(database)

	postRoot := types.Hash{0xCD}
	if err := persistence.SaveBatch(&Batch{Index: 1, PostStateRoot: postRoot, Status: BatchStatusSubmitted}); err != nil {
		t.Fatalf("SaveBatch: %v", err)
	}
	if err := persistence.SaveBatchMeta(2, postRoot); err != nil {
		t.Fatalf("SaveBatchMeta: %v", err)
	}

	cfg := DefaultRollupConfig()
	engine, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine: %v", err)
	}
	engine.SetPersistence(persistence)
	engine.SetRequireTxSig(false)

	if err := engine.RestoreState(); err == nil {
		t.Fatal("RestoreState succeeded with persisted batches but a missing state snapshot — engine would resume from an empty L2 state")
	}
}
