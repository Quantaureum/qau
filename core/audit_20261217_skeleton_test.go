// Quantaureum Node source, version 1.0.0.
package core

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// Audit 2026-12-17: skeleton (header-first) sync must not accept a header
// whose epoch is decoupled from its slot. Before the fix a validator elected
// for one slot could set Epoch 0/1, skip the accumulator gate, and fabricate
// headers at arbitrary heights to poison the snap pivot state root.
func TestAudit_ValidateSkeletonHeaderBindsEpochToSlot(t *testing.T) {
	v := NewBlockValidator(1668, MaxBlockGasLimitProtocol)
	parent := &encoding.BlockHeader{
		Version:   1,
		Height:    100,
		Timestamp: 1_700_000_000,
		ChainID:   1668,
		Slot:      0,
		Epoch:     0,
		GasLimit:  30_000_000,
		ProposerAddr: types.Address{
			0x11,
		},
	}
	slot := uint64(consensus.SlotsPerEpoch)
	header := &encoding.BlockHeader{
		Version:   1,
		Height:    parent.Height + 5, // skipped heights (step > 1)
		Timestamp: parent.Timestamp + int64(slot)*int64(consensus.SlotDuration.Seconds()),
		ChainID:   1668,
		Slot:      slot,
		Epoch:     0, // wrong: this slot belongs to epoch 1
		GasLimit:  30_000_000,
		ProposerAddr: types.Address{
			0x22,
		},
	}

	if err := v.ValidateSkeletonHeader(header, parent); !errors.Is(err, ErrEpochSlotMismatch) {
		t.Fatalf("epoch-0 header at slot %d: err = %v, want ErrEpochSlotMismatch", slot, err)
	}

	// With the epoch bound correctly, finality checkpoints ahead of the
	// header's epoch are still rejected.
	header.Epoch = consensus.SlotToEpoch(slot)
	header.JustifiedEpoch = header.Epoch + 1
	if err := v.ValidateSkeletonHeader(header, parent); !errors.Is(err, ErrInvalidFinalityCheckpoint) {
		t.Fatalf("ahead-of-epoch checkpoint: err = %v, want ErrInvalidFinalityCheckpoint", err)
	}

	// Checkpoints must reference already-completed epochs (strict R9 header
	// finality rule is active by default): epoch-1 checkpoints are valid.
	header.JustifiedEpoch = header.Epoch - 1
	header.FinalizedEpoch = header.Epoch - 1
	if err := v.ValidateSkeletonHeader(header, parent); err != nil {
		t.Fatalf("valid skipped header rejected: %v", err)
	}

	// A slot that does not advance past the parent is rejected.
	badSlot := *header
	badSlot.Slot = parent.Slot
	badSlot.Epoch = consensus.SlotToEpoch(badSlot.Slot)
	if err := v.ValidateSkeletonHeader(&badSlot, parent); err == nil {
		t.Fatal("header with a non-increasing slot must be rejected")
	}
}
