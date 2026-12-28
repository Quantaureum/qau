package node

import "testing"

func TestGHSAXwvpSyncerResetHeightForRollback(t *testing.T) {
	s := &Syncer{currentHeight: 100, stateVerifiedHeight: 90, startHeight: 50}
	s.UpdateCurrentHeight(40) // monotonic API intentionally ignores forward rollback
	if s.currentHeight != 100 {
		t.Fatalf("UpdateCurrentHeight moved height down to %d", s.currentHeight)
	}
	s.ResetHeightForRollback(39)
	if s.currentHeight != 39 || s.stateVerifiedHeight != 39 || s.startHeight != 39 {
		t.Fatalf("after rollback: current=%d verified=%d start=%d, want all 39",
			s.currentHeight, s.stateVerifiedHeight, s.startHeight)
	}
}
