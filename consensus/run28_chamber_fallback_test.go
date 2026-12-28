// Quantaureum Node source, version 1.0.0.
package consensus

import "testing"

// Regression test for
// qau.consensus.qpos-proposer.chamber-fallback-skips-eligibility
// (fresh-2026-12-16 run-28): when no eligible alternate can satisfy the
// chambers CanPropose gate, proposer selection must fail closed instead of
// returning the chamber-barred initial proposer.
func TestRun28ChamberFallbackFailsClosedWhenNoEligibleAlternate(t *testing.T) {
	SetProposerFallbackV2Enabled(true)
	t.Cleanup(func() { SetProposerFallbackV2Enabled(false) })
	declareDevnetForTest(t)
	vs := createTestValidatorSet(t, 3)
	qpos, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()
	if !qpos.HasChambers() {
		t.Fatal("chambers not initialized")
	}

	// Blacklist every validator so CanPropose is false for the initial pick
	// and for every alternate.
	qpos.mu.Lock()
	qpos.blacklistCheck = func(int, ...int64) bool { return true }
	qpos.mu.Unlock()

	if proposer, err := qpos.GetProposerForSlot(1); err == nil {
		t.Fatalf("expected fail-closed error when no eligible proposer can propose, got %+v", proposer)
	}
}
