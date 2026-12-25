// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// TestVerifyDoubleVoteEvidence_SameEpochDifferentSlots pins the RUN-13
// invariant: two conflicting attestations that share a target epoch but
// carry different target roots at different slots must verify as double-vote
// evidence. attestationToVote stores the slot in Vote.Height, so evidence
// built from cross-slot conflicts can never satisfy an equal-height check.
func TestVerifyDoubleVoteEvidence_SameEpochDifferentSlots(t *testing.T) {
	qpos, sm, _, _, privKey, _, targetAddr, _ := setupR4GOV02Test(t)

	att1 := &Attestation{
		Slot:            SlotsPerEpoch * 5,
		BeaconBlockRoot: types.Hash{0x01},
		Source:          AttestationCheckpoint{Epoch: 4, Root: types.Hash{0xa1}},
		Target:          AttestationCheckpoint{Epoch: 5, Root: types.Hash{0xb1}},
	}
	att2 := &Attestation{
		Slot:            SlotsPerEpoch*5 + 1,
		BeaconBlockRoot: types.Hash{0x02},
		Source:          AttestationCheckpoint{Epoch: 4, Root: types.Hash{0xa1}},
		Target:          AttestationCheckpoint{Epoch: 5, Root: types.Hash{0xb2}},
	}
	if err := qpos.SignAttestation(att1, privKey); err != nil {
		t.Fatalf("SignAttestation(att1) failed: %v", err)
	}
	if err := qpos.SignAttestation(att2, privKey); err != nil {
		t.Fatalf("SignAttestation(att2) failed: %v", err)
	}

	evidence := &SlashingEvidence{
		Reason:        SlashingReasonDoubleVote,
		ValidatorAddr: targetAddr,
		Height:        att1.Slot,
		Timestamp:     time.Now().Unix(),
		Vote1:         attestationToVote(att1, targetAddr),
		Vote2:         attestationToVote(att2, targetAddr),
	}
	if err := sm.VerifyDoubleVoteEvidence(evidence); err != nil {
		t.Fatalf("VerifyDoubleVoteEvidence rejected same-epoch conflict across slots: %v", err)
	}

	blockTime := time.Now().Unix()
	if _, err := sm.SubmitEvidence(evidence, sm.systemCaller, blockTime); err != nil {
		t.Fatalf("SubmitEvidence rejected same-epoch conflict across slots: %v", err)
	}
}
