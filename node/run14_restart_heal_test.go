// Quantaureum Node source, version 1.0.0.
package node

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// Run-14 audit regression: the fastboot restore path must preserve the
// producing header height of each persisted accumulator. Restoring through
// SetEpochVRFAccumulator recorded height 0, so after a restart a mid-epoch
// parent looked "recorded at or below the parent height" and the 8-reject
// heal gate fired again.
func TestRun14_RestartRestore_MidEpochParentKeepsHealDisabled(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())

	// Previous session's persisted checkpoint: epoch 3's running accumulator
	// was recorded at the epoch-3 tip (height 10); epoch 1 feeds epoch 3's
	// proposer shuffle.
	if err := bs.PutVRFAccumulatorAtHeight(1, types.Hash{0x01}, 1); err != nil {
		t.Fatalf("PutVRFAccumulatorAtHeight(1): %v", err)
	}
	if err := bs.PutVRFAccumulatorAtHeight(3, types.Hash{0xAA, 0xBB}, 10); err != nil {
		t.Fatalf("PutVRFAccumulatorAtHeight(3): %v", err)
	}

	accs, err := bs.LoadVRFAccumulators()
	if err != nil {
		t.Fatalf("LoadVRFAccumulators: %v", err)
	}
	heights, err := bs.LoadVRFAccumulatorHeights()
	if err != nil {
		t.Fatalf("LoadVRFAccumulatorHeights: %v", err)
	}

	qpos, err := consensus.NewQPOS(r88BPValidatorSet(t))
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}

	// Fastboot-style restore: tip block is height 10, epoch 3.
	restored := restoreFastbootVRFAccumulators(qpos, accs, heights, 3, 10)
	if restored != 2 {
		t.Fatalf("restored %d epoch accumulator(s); want 2", restored)
	}
	if got := qpos.GetEpochVRFAccumulatorHeight(3); got != 10 {
		t.Fatalf("restored height for epoch 3 = %d; want 10 (height must survive the restart)", got)
	}

	v := core.NewQPOSElectionVerifier(qpos)

	expected, err := qpos.GetProposerForSlot(96)
	if err != nil || expected == nil {
		t.Fatalf("GetProposerForSlot: err=%v expected=%v", err, expected)
	}
	wrong := types.Address{0xEE}
	if wrong == expected.Address {
		wrong = types.Address{0xED}
	}

	// Parent at height 9 in the same epoch: its header carries the earlier
	// running accumulator, which legitimately differs from the restored
	// epoch-3 tip value.
	parent := &encoding.BlockHeader{
		Height:         9,
		Slot:           89,
		Epoch:          3,
		VRFAccumulator: types.Hash{0xAA},
	}
	if !v.LocalAccumulatorMatchesHeader(parent) {
		t.Fatalf("mid-epoch parent after fastboot restore must be treated as consistent (heal disabled)")
	}
	for i := 0; i < 8; i++ {
		allowHeal := !v.LocalAccumulatorMatchesHeader(parent)
		if allowHeal {
			t.Fatalf("attempt %d: mid-epoch parent re-enabled the heal gate after restart", i+1)
		}
		err := v.VerifyProposerWithHeal(wrong, 96, 3, allowHeal)
		if err == nil || errors.Is(err, core.ErrProposerScheduleNotReady) {
			t.Fatalf("attempt %d: mismatch accepted/healed for mid-epoch parent: %v", i+1, err)
		}
	}
	if v.IsEpochHealed(3) {
		t.Fatalf("epoch 3 permanently healed from a mid-epoch parent after restart")
	}
}

// A corrupted accumulator recorded at or below the parent's height must still
// enable the heal after a restart restore.
func TestRun14_RestartRestore_CorruptedAccAtOrBelowParentHeightAllowsHeal(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())

	// The store tip is epoch 4 (height 10); epoch 3 carries a corrupted
	// accumulator recorded at height 8, at or below the parent at height 9.
	if err := bs.PutVRFAccumulatorAtHeight(1, types.Hash{0x01}, 1); err != nil {
		t.Fatalf("PutVRFAccumulatorAtHeight(1): %v", err)
	}
	if err := bs.PutVRFAccumulatorAtHeight(3, types.Hash{0xCC}, 8); err != nil {
		t.Fatalf("PutVRFAccumulatorAtHeight(3): %v", err)
	}
	if err := bs.PutVRFAccumulatorAtHeight(4, types.Hash{0x44}, 10); err != nil {
		t.Fatalf("PutVRFAccumulatorAtHeight(4): %v", err)
	}

	accs, err := bs.LoadVRFAccumulators()
	if err != nil {
		t.Fatalf("LoadVRFAccumulators: %v", err)
	}
	heights, err := bs.LoadVRFAccumulatorHeights()
	if err != nil {
		t.Fatalf("LoadVRFAccumulatorHeights: %v", err)
	}

	qpos, err := consensus.NewQPOS(r88BPValidatorSet(t))
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	restoreFastbootVRFAccumulators(qpos, accs, heights, 4, 10)
	if got := qpos.GetEpochVRFAccumulatorHeight(3); got != 8 {
		t.Fatalf("restored height for epoch 3 = %d; want 8", got)
	}

	v := core.NewQPOSElectionVerifier(qpos)
	v.SetHealThreshold(1)

	expected, err := qpos.GetProposerForSlot(96)
	if err != nil || expected == nil {
		t.Fatalf("GetProposerForSlot: err=%v expected=%v", err, expected)
	}
	wrong := types.Address{0xEE}
	if wrong == expected.Address {
		wrong = types.Address{0xED}
	}

	parent := &encoding.BlockHeader{
		Height:         9,
		Slot:           90,
		Epoch:          3,
		VRFAccumulator: types.Hash{0xAA},
	}
	if v.LocalAccumulatorMatchesHeader(parent) {
		t.Fatalf("corrupted local accumulator recorded below parent height must enable heal")
	}
	allowHeal := !v.LocalAccumulatorMatchesHeader(parent)
	if err := v.VerifyProposerWithHeal(wrong, 96, 3, allowHeal); !errors.Is(err, core.ErrProposerScheduleNotReady) {
		t.Fatalf("corrupted local accumulator: expected heal, got %v", err)
	}
}

// A legacy checkpoint restored without a producing height must fail the heal
// gate closed instead of treating the entry as recorded at height 0.
func TestRun14_RestartRestore_UnknownHeightFailsClosed(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	if err := bs.PutVRFAccumulatorAtHeight(1, types.Hash{0x01}, 1); err != nil {
		t.Fatalf("PutVRFAccumulatorAtHeight(1): %v", err)
	}
	// Legacy write: accumulator only, no producing height.
	if err := bs.PutVRFAccumulator(3, types.Hash{0xAA, 0xBB}); err != nil {
		t.Fatalf("PutVRFAccumulator(3): %v", err)
	}
	accs, err := bs.LoadVRFAccumulators()
	if err != nil {
		t.Fatalf("LoadVRFAccumulators: %v", err)
	}
	heights, err := bs.LoadVRFAccumulatorHeights()
	if err != nil {
		t.Fatalf("LoadVRFAccumulatorHeights: %v", err)
	}
	if _, ok := heights[3]; ok {
		t.Fatalf("legacy checkpoint unexpectedly recorded a height")
	}

	qpos, err := consensus.NewQPOS(r88BPValidatorSet(t))
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	restoreFastbootVRFAccumulators(qpos, accs, heights, 3, 10)
	// The tip epoch's producing height is known from the tip block itself.
	if got := qpos.GetEpochVRFAccumulatorHeight(3); got != 10 {
		t.Fatalf("tip epoch height = %d; want 10", got)
	}
	// A non-tip epoch with an unknown height stays at 0.
	qpos.SetEpochVRFAccumulatorAtHeight(2, types.Hash{0x22}, 0)
	restoreFastbootVRFAccumulators(qpos, map[uint64]types.Hash{2: {0x22}}, nil, 3, 10)
	if got := qpos.GetEpochVRFAccumulatorHeight(2); got != 0 {
		t.Fatalf("legacy epoch height = %d; want 0 (unknown)", got)
	}

	v := core.NewQPOSElectionVerifier(qpos)
	qpos.SetEpochVRFAccumulator(1, types.Hash{0x01})
	parent := &encoding.BlockHeader{
		Height:         9,
		Slot:           89,
		Epoch:          2,
		VRFAccumulator: types.Hash{0xAA},
	}
	if !v.LocalAccumulatorMatchesHeader(parent) {
		t.Fatalf("unknown producing height must keep the heal gate closed")
	}
}
