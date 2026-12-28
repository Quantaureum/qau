// Quantaureum Node source, version 1.0.0.
package block

import (
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// Regression test for
// qaudb/blockstore:delete-blocks-from-height-drops-genesis-tip
// (fresh-2026-12-16 run-21): when a rollback leaves only genesis, the store
// must keep latestBlockKey pointing at genesis instead of clearing the tip.
func TestRun21DeleteBlocksFromHeightKeepsGenesisTip(t *testing.T) {
	database := db.NewMemDB()
	bs := NewBlockStore(database)

	genesis := r37MakeBlock(0, types.Hash{}, 0, 0x00)
	if err := bs.PutBlock(genesis); err != nil {
		t.Fatalf("PutBlock genesis: %v", err)
	}
	parent := ComputeBlockHash(genesis)
	for h := uint64(1); h <= 2; h++ {
		b := r37MakeBlock(h, parent, 0, byte(h))
		if err := bs.PutBlock(b); err != nil {
			t.Fatalf("PutBlock h%d: %v", h, err)
		}
		parent = ComputeBlockHash(b)
	}

	deleted, err := bs.DeleteBlocksFromHeight(1)
	if err != nil {
		t.Fatalf("DeleteBlocksFromHeight(1): %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted %d blocks, want 2", deleted)
	}

	latest, err := bs.GetLatestBlock()
	if err != nil {
		t.Fatalf("GetLatestBlock after rollback to genesis: %v", err)
	}
	if latest.Header.Height != 0 {
		t.Fatalf("latest height = %d, want genesis (0)", latest.Header.Height)
	}
	if got, want := ComputeBlockHash(latest), ComputeBlockHash(genesis); got != want {
		t.Fatalf("latest hash = %x, want genesis %x", got[:8], want[:8])
	}

	// The persisted pointer must survive a cold reload.
	reloaded := NewBlockStore(database)
	cold, err := reloaded.GetLatestBlock()
	if err != nil {
		t.Fatalf("GetLatestBlock on reloaded store: %v", err)
	}
	if cold.Header.Height != 0 {
		t.Fatalf("reloaded latest height = %d, want 0", cold.Header.Height)
	}

	// Deleting genesis itself must still clear the tip.
	if _, err := bs.DeleteBlocksFromHeight(0); err != nil {
		t.Fatalf("DeleteBlocksFromHeight(0): %v", err)
	}
	if _, err := bs.GetLatestBlock(); err == nil {
		t.Fatal("GetLatestBlock succeeded after deleting genesis")
	}
}
