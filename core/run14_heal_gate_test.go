// Quantaureum Node source, version 1.0.0.
package core

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// Run-14 audit regression: the heal gate must compare like-for-like. The
// local per-epoch accumulator is the running value at the newest local block
// of the epoch, while a parent header carries the value at its own height. A
// mid-epoch parent whose accumulator differs only because a newer local block
// exists in the same epoch must not enable the heal gate; otherwise an
// unelected validator submits 8 mismatching blocks parented on that older
// header and permanently unlocks the epoch.
func TestRun14_HealGate_RejectsMidEpochParentMismatch(t *testing.T) {
	q := r58NewTestQPOS(t)
	q.SetEpochVRFAccumulator(1, types.Hash{0x01}) // epoch-2 accumulator for epoch 3
	// Local head of epoch 3 sits at height 10 with the running accumulator.
	q.SetEpochVRFAccumulatorAtHeight(3, types.Hash{0xAA, 0xBB}, 10)

	v := NewQPOSElectionVerifier(q)

	expected, err := q.GetProposerForSlot(96)
	if err != nil || expected == nil {
		t.Fatalf("GetProposerForSlot: err=%v expected=%v", err, expected)
	}
	wrong := types.Address{0xEE}
	if wrong == expected.Address {
		wrong = types.Address{0xED}
	}

	// Parent at height 9 in the same epoch: its header accumulator is the
	// earlier running value and legitimately differs from the local head's.
	parent := &encoding.BlockHeader{
		Height:         9,
		Slot:           89,
		Epoch:          3,
		VRFAccumulator: types.Hash{0xAA},
	}

	if !v.LocalAccumulatorMatchesHeader(parent) {
		t.Errorf("mid-epoch parent must be treated as consistent (heal disabled)")
	}

	for i := 0; i < defaultHealThreshold; i++ {
		allowHeal := !v.LocalAccumulatorMatchesHeader(parent)
		err := v.VerifyProposerWithHeal(wrong, 96, 3, allowHeal)
		if err == nil || errors.Is(err, ErrProposerScheduleNotReady) {
			t.Fatalf("attempt %d: mismatch accepted/healed for mid-epoch parent: %v", i+1, err)
		}
	}
	if v.IsEpochHealed(3) {
		t.Fatalf("epoch 3 permanently healed from a mid-epoch parent")
	}
}

// A genuinely polluted local accumulator recorded at the parent's own height
// must still allow the heal to fire.
func TestRun14_HealGate_AllowsPollutedLocalAtParentHeight(t *testing.T) {
	q := r58NewTestQPOS(t)
	q.SetEpochVRFAccumulator(1, types.Hash{0x01})
	q.SetEpochVRFAccumulatorAtHeight(3, types.Hash{0xCC}, 10)

	v := NewQPOSElectionVerifier(q)
	v.SetHealThreshold(1)

	expected, err := q.GetProposerForSlot(96)
	if err != nil || expected == nil {
		t.Fatalf("GetProposerForSlot: err=%v expected=%v", err, expected)
	}
	parent := &encoding.BlockHeader{
		Height:         10,
		Slot:           90,
		Epoch:          3,
		VRFAccumulator: types.Hash{0xAA},
	}
	if v.LocalAccumulatorMatchesHeader(parent) {
		t.Fatalf("same-height accumulator mismatch must enable heal")
	}

	wrong := types.Address{0xEE}
	if expected != nil && wrong == expected.Address {
		wrong = types.Address{0xED}
	}
	allowHeal := !v.LocalAccumulatorMatchesHeader(parent)
	if err := v.VerifyProposerWithHeal(wrong, 96, 3, allowHeal); !errors.Is(err, ErrProposerScheduleNotReady) {
		t.Fatalf("polluted local accumulator: expected heal, got %v", err)
	}
}
