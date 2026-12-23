// Quantaureum Node source, version 1.0.0.
package node

import "testing"

// R119-STATE-TRUST-AUTOHEAL regression tests (2026-12-21).
//
// A failed fork rollback (no in-memory before-images) used to lock a node out
// of production until an operator restarted it — even after the syncer had
// re-imported canonical blocks and the recomputed state root matched the
// canonical header root block after block (mainnet: a validator whose
// self-produced fork was healed by R117 stayed stateTrusted=false, kept
// attesting but never proposing). A GENUINE verified match at or above the
// break height now clears the hard break; the soft-match path and the R63
// canonical-trust accept path must NOT clear it.

func TestR119_StateTrustHardBreakClearedByVerifiedMatch(t *testing.T) {
	tr := newStateTrust()
	if !tr.breakHardAt(547038, "fork rollback failed") {
		t.Fatal("first breakHardAt must report the break")
	}
	if tr.ok() {
		t.Fatal("hard break must disable trust")
	}
	// Ordinary recordMatch (also fed by the R63 canonical-trust accept path)
	// must NOT clear a hard break.
	tr.recordMatch()
	if tr.ok() {
		t.Fatal("recordMatch must not clear a hard break")
	}
	if tr.clearHardAfterVerifiedMatch(0) {
		t.Fatal("height 0 must not clear a hard break")
	}
	if tr.clearHardAfterVerifiedMatch(547037) {
		t.Fatal("a verified match below the break height must not clear the break")
	}
	if tr.ok() {
		t.Fatal("still broken after a match below break height")
	}
	if !tr.clearHardAfterVerifiedMatch(547038) {
		t.Fatal("a verified match at the break height must clear the hard break")
	}
	if !tr.ok() {
		t.Fatal("trust must be restored after a genuine verified match")
	}
	if tr.clearHardAfterVerifiedMatch(547039) {
		t.Fatal("second clear must report false (nothing left to clear)")
	}
}

func TestR119_StateTrustSoftBreakUnaffected(t *testing.T) {
	tr := newStateTrust()
	tr.streakLimit = 2
	tr.recordMismatch("a")
	tr.recordMismatch("b")
	if tr.ok() {
		t.Fatal("soft break expected after reaching the streak limit")
	}
	if tr.clearHardAfterVerifiedMatch(10) {
		t.Fatal("verified-match hard clear must not clear a soft break")
	}
	tr.recordMatch()
	if !tr.ok() {
		t.Fatal("soft break must clear on a matching root (existing behavior)")
	}
}

func TestR119_NodeMarkBrokenAtAndAutoClear(t *testing.T) {
	n := &Node{stateTrust: newStateTrust()}
	n.markStateTrustBrokenAt(100, "fork rollback to height 100 failed")
	if n.IsStateTrusted() {
		t.Fatal("hard break at height 100 must disable trust")
	}
	n.recordStateRootMatch()
	if n.IsStateTrusted() {
		t.Fatal("plain root match must not clear the hard break")
	}
	n.clearStateTrustAfterVerifiedMatch(99)
	if n.IsStateTrusted() {
		t.Fatal("verified match below break height must not re-enable production")
	}
	n.clearStateTrustAfterVerifiedMatch(100)
	if !n.IsStateTrusted() {
		t.Fatal("verified match at/above break height must re-enable production")
	}
	if n.StateTrustDetail() != "" {
		t.Fatalf("reason must be cleared, got %q", n.StateTrustDetail())
	}
}

func TestR119_SyncerGenuineMatchHook(t *testing.T) {
	s := &Syncer{}
	var verified []uint64
	s.SetOnStateVerifiedMatch(func(height uint64) {
		verified = append(verified, height)
	})
	s.reportStateRoot(5, false)
	s.reportStateRoot(6, true)
	s.reportStateRoot(7, true)

	if len(verified) != 2 || verified[0] != 6 || verified[1] != 7 {
		t.Fatalf("onStateVerifiedMatch calls = %v, want [6 7] (only genuine matches)", verified)
	}

	// Bare syncers without the hook must not panic.
	bare := &Syncer{}
	bare.reportStateRoot(1, true)
}
