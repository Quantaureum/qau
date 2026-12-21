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

// R121-STAKING-CKPT-FORK regression test (2026-12-21): a fork rollback that
// replaced the block a staking scan checkpoint was anchored to used to leave a
// stale checkpoint that failed validation on every later boot and forced a
// full-genesis rescan (35-56 min on slow validator disks). Repair truncates
// the checkpoint to forkHeight-1, re-anchors to the canonical hash there and
// keeps the records of the still-canonical blocks below the fork.
func TestR121_RepairStakingCheckpointAfterFork(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	for h := uint64(0); h <= 5; h++ {
		blk := &encoding.Block{Header: &encoding.BlockHeader{
			Height:    h,
			Slot:      h,
			Timestamp: 1700000000 + int64(h),
		}}
		if err := bs.PutBlock(blk); err != nil {
			t.Fatalf("PutBlock %d: %v", h, err)
		}
	}
	h4, err := bs.GetBlockHash(4)
	if err != nil {
		t.Fatalf("GetBlockHash(4): %v", err)
	}
	h5, err := bs.GetBlockHash(5)
	if err != nil {
		t.Fatalf("GetBlockHash(5): %v", err)
	}

	dir := t.TempDir()
	n := &Node{config: &Config{DataDir: dir}, blockStore: bs}
	path := filepath.Join(dir, stakingScanCheckpointFile)

	writeCP := func(cp *stakingScanCheckpoint) {
		t.Helper()
		data, err := json.Marshal(cp)
		if err != nil {
			t.Fatalf("marshal checkpoint: %v", err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatalf("write checkpoint: %v", err)
		}
	}
	readCP := func() *stakingScanCheckpoint {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read checkpoint: %v", err)
		}
		var cp stakingScanCheckpoint
		if err := json.Unmarshal(data, &cp); err != nil {
			t.Fatalf("unmarshal checkpoint: %v", err)
		}
		return &cp
	}

	// Stale checkpoint anchored to the abandoned fork block at height 5, with
	// one canonical record below the fork and one on the orphaned block.
	stale := &stakingScanCheckpoint{
		Version:       stakingScanCheckpointVersion,
		LastHeight:    5,
		LastBlockHash: types.Hash{0xde, 0xad, 0xbe, 0xef}.String(),
		Stakes: []stakingScanRecord{
			{
				From:        types.Address{0x01}.ToHexAddress(),
				Value:       "1000",
				BlockHeight: 3,
				TxHash:      strings.Repeat("ab", 32),
				Status:      1,
				Seq:         1,
			},
			{
				From:        types.Address{0x01}.ToHexAddress(),
				Value:       "2000",
				BlockHeight: 5,
				TxHash:      strings.Repeat("cd", 32),
				Status:      1,
				Seq:         2,
			},
		},
	}
	writeCP(stale)
	n.repairStakingScanCheckpointAfterFork(5)

	got := readCP()
	if got.LastHeight != 4 {
		t.Fatalf("repaired LastHeight = %d, want 4 (forkHeight-1)", got.LastHeight)
	}
	if got.LastBlockHash != h4.String() {
		t.Fatalf("repaired anchor = %s, want canonical height-4 hash %s", got.LastBlockHash, h4.String())
	}
	if len(got.Stakes) != 1 || got.Stakes[0].BlockHeight != 3 {
		t.Fatalf("records at/above the fork must be dropped, below-fork record kept: %+v", got.Stakes)
	}
	if err := got.validate(); err != nil {
		t.Fatalf("repaired checkpoint must stay valid: %v", err)
	}

	// A checkpoint already anchored to the canonical chain (e.g. a rescan
	// finished while the repair waited for the scan lock) is left untouched.
	valid := &stakingScanCheckpoint{
		Version:       stakingScanCheckpointVersion,
		LastHeight:    5,
		LastBlockHash: h5.String(),
	}
	writeCP(valid)
	n.repairStakingScanCheckpointAfterFork(5)
	got = readCP()
	if got.LastHeight != 5 || got.LastBlockHash != h5.String() {
		t.Fatalf("valid checkpoint must be untouched, got height=%d hash=%s", got.LastHeight, got.LastBlockHash)
	}

	// Fork to genesis / fork at height 1 removes the unusable checkpoint.
	writeCP(stale)
	n.repairStakingScanCheckpointAfterFork(1)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("checkpoint anchored at/above forkHeight=1 must be removed, stat err=%v", err)
	}
}
