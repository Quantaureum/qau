// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// TestVerifyDoubleVoteEvidence_SameEpochDifferentSlots pins the LEGACY
// compatibility invariant: cross-slot attestation conflicts are NOT accepted
// by VerifyDoubleVoteEvidence because the canonical permanent-slash evidence
// verifier requires equal heights. Accepting them only in this verifier made
// new nodes slash locally on evidence that block validation rejects (the
// 2026-12-28 production fork). This behavior must remain legacy until a
// coordinated, activation-gated upgrade updates every verifier.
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
	if err := sm.VerifyDoubleVoteEvidence(evidence); err == nil {
		t.Fatal("VerifyDoubleVoteEvidence accepted cross-slot evidence without a coordinated activation gate")
	}

	blockTime := time.Now().Unix()
	if _, err := sm.SubmitEvidence(evidence, sm.systemCaller, blockTime); err == nil {
		t.Fatal("SubmitEvidence accepted cross-slot evidence without a coordinated activation gate")
	}
}
