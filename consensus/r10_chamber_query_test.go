// Quantaureum Node source, version 1.0.0.
package consensus

import "testing"

// TestRun10_PublicProposerQueryDoesNotOverwriteExecutiveRole verifies that the
// read-only proposer lookup used by public RPC queries no longer mutates the
// chamber role map, and that AssignProposing refuses to replace a later-epoch
// Executive role with a past-epoch Proposing role.
func TestRun10_PublicProposerQueryDoesNotOverwriteExecutiveRole(t *testing.T) {
	SetProposerFallbackV2Enabled(true)
	t.Cleanup(func() { SetProposerFallbackV2Enabled(false) })
	declareDevnetForTest(t)
	vs := createTestValidatorSet(t, 10)
	qpos, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()
	coordinator := qpos.GetChambersCoordinator()
	if coordinator == nil {
		t.Fatal("coordinator is nil")
	}

	pastEpoch := uint64(4)
	pastSlot := pastEpoch * SlotsPerEpoch
	currentSlot := (pastEpoch + 1) * SlotsPerEpoch

	proposer, err := qpos.GetProposerForSlot(pastSlot)
	if err != nil || proposer == nil {
		t.Fatalf("GetProposerForSlot(%d) failed: %v", pastSlot, err)
	}
	proposerIdx := vs.GetValidatorIndex(proposer.Address)
	if proposerIdx < 0 {
		t.Fatal("elected proposer is not in the validator set")
	}

	// The validator is an Executive member for the current epoch.
	currentEpoch := SlotToEpoch(currentSlot)
	if err := coordinator.AssignExecutive([]int{proposerIdx}, currentEpoch); err != nil {
		t.Fatalf("AssignExecutive failed: %v", err)
	}

	// A caller-chosen past slot must not overwrite the Executive role.
	if _, err := qpos.GetProposerForSlot(pastSlot); err != nil {
		t.Fatalf("GetProposerForSlot(%d) failed: %v", pastSlot, err)
	}
	if got := coordinator.assignment.GetChamber(proposerIdx); got != ChamberExecutive {
		t.Fatalf("chamber role = %v after a past-slot proposer query, want Executive", got)
	}
	if coordinator.CanPropose(proposerIdx, currentSlot) {
		t.Fatal("Executive member is allowed to propose after the past-slot query (power separation bypassed)")
	}
	if coordinator.CanAttest(proposerIdx, currentSlot) {
		t.Fatal("Executive member is allowed to attest after the past-slot query (power separation bypassed)")
	}

	// Direct AssignProposing for the past epoch must also fail closed.
	if err := coordinator.AssignProposing(proposerIdx, pastSlot); err == nil {
		t.Fatal("AssignProposing for a past epoch succeeded and would overwrite an Executive role")
	}
	if got := coordinator.assignment.GetChamber(proposerIdx); got != ChamberExecutive {
		t.Fatalf("chamber role = %v after rejected AssignProposing, want Executive", got)
	}
}
