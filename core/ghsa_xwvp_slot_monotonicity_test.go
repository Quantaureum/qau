package core

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/encoding"
)

func TestGHSAXwvpSameSlotExtensionGated(t *testing.T) {
	bv := r39P1_04NewDevBV(t)
	parent := r39P1_04FixedParent()

	sameSlot := func() *encoding.BlockHeader {
		child := r39P1_04FixedChild(parent, bv)
		child.Slot = parent.Slot
		child.Epoch = consensus.SlotToEpoch(child.Slot)
		return child
	}

	// Gate unset (0): legacy behavior remains unchanged for historical replay.
	if err := bv.ValidateHeader(sameSlot(), parent); err != nil {
		t.Fatalf("legacy same-slot validation failed with gate unset: %v", err)
	}

	// Gate armed at this height: same-slot extension must be rejected.
	bv.SetSlotMonotonicityActivationHeight(1)
	if err := bv.ValidateHeader(sameSlot(), parent); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("same-slot extension err = %v, want ErrInvalidTimestamp", err)
	}

	// A strictly later slot still passes once the gate is armed.
	if err := bv.ValidateHeader(r39P1_04FixedChild(parent, bv), parent); err != nil {
		t.Fatalf("valid next-slot header rejected with gate armed: %v", err)
	}

	// Activation above the child height does not retroactively reject history.
	bv.SetSlotMonotonicityActivationHeight(2)
	if err := bv.ValidateHeader(sameSlot(), parent); err != nil {
		t.Fatalf("pre-activation same-slot header rejected: %v", err)
	}
}
