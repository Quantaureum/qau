// Quantaureum Node source, version 1.0.0.
package core

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// Audit run-07 regression: ValidateProposerEligibility runs on unauthenticated
// peer-supplied skeleton headers and must never heal (poison healedEpochs).
func TestAudit_R7_SkeletonProposerEligibilityNeverHeals(t *testing.T) {
	q := r58NewTestQPOS(t)
	q.SetEpochVRFAccumulator(1, types.Hash{0x01})

	v := NewQPOSElectionVerifier(q)
	v.SetHealThreshold(1) // would heal on first mismatch if allowed

	bv := NewBlockValidator(1, 30_000_000)
	bv.SetElectionVerifier(v)

	expected, err := q.GetProposerForSlot(96)
	if err != nil || expected == nil {
		t.Fatalf("GetProposerForSlot: err=%v expected=%v", err, expected)
	}
	wrong := types.Address{0xEE}
	if wrong == expected.Address {
		wrong = types.Address{0xED}
	}

	hdr := &encoding.BlockHeader{ProposerAddr: wrong, Slot: 96, Epoch: 3}
	for i := 0; i < 10; i++ {
		err := bv.ValidateProposerEligibility(hdr)
		if err == nil || errors.Is(err, ErrProposerScheduleNotReady) {
			t.Fatalf("attempt %d: mismatch accepted/healed on skeleton path: %v", i+1, err)
		}
	}
	if v.IsEpochHealed(3) {
		t.Fatal("skeleton path poisoned healedEpochs for epoch 3")
	}
}
