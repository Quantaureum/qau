// Quantaureum Node source, version 1.0.0.
package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// R124: a legacy v4 checkpoint anchored below the withdraw activation height
// has complete coverage (withdraw_unstake is rejected below activation), so
// the loader migrates it to v5 in memory instead of forcing a full-genesis
// rescan. A v4 checkpoint at/above activation is still rejected.
func TestR124_MigrateStakingCheckpointV4BelowWithdrawActivation(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	for h := uint64(0); h <= 10; h++ {
		blk := &encoding.Block{Header: &encoding.BlockHeader{
			Height:    h,
			Slot:      h,
			Timestamp: 1700000000 + int64(h),
		}}
		if err := bs.PutBlock(blk); err != nil {
			t.Fatalf("PutBlock %d: %v", h, err)
		}
	}
	h5, err := bs.GetBlockHash(5)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cp := &stakingScanCheckpoint{
		Version:       4,
		LastHeight:    5,
		LastBlockHash: h5.String(),
		Stakes: []stakingScanRecord{{
			From:        types.Address{0x01}.ToHexAddress(),
			Value:       "1000",
			BlockHeight: 3,
			TxHash:      strings.Repeat("ab", 32),
			Status:      1,
			Seq:         1,
		}},
	}
	data, err := json.Marshal(cp)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stakingScanCheckpointFile)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	n := &Node{
		config:     &Config{DataDir: dir, UnstakeWithdrawActivationHeight: 6},
		blockStore: bs,
	}
	loaded := n.loadValidatedStakingScanCheckpoint(10)
	if loaded == nil {
		t.Fatal("legacy v4 checkpoint below withdraw activation must be accepted via migration")
	}
	if loaded.Version != stakingScanCheckpointVersion {
		t.Fatalf("migrated version = %d, want %d", loaded.Version, stakingScanCheckpointVersion)
	}
	if len(loaded.Withdraws) != 0 || len(loaded.Stakes) != 1 {
		t.Fatalf("unexpected migrated checkpoint content: %+v", loaded)
	}

	// At/above activation a v4 checkpoint may be missing withdraw records and
	// must still be rejected (full rescan).
	n.config.UnstakeWithdrawActivationHeight = 5
	if got := n.loadValidatedStakingScanCheckpoint(10); got != nil {
		t.Fatal("legacy v4 checkpoint at/above withdraw activation must be rejected")
	}
}
