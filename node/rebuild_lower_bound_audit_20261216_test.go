// Quantaureum Node source, version 1.0.0.
package node

import "testing"

func TestAudit_RebuildLowerBoundAfterRestart(t *testing.T) {
	// After Start() sets startHeight = currentHeight, the R115B restart
	// rebuild must fall back to 0 so rebuildState's lch reconciliation runs
	// instead of returning early on toHeight <= fromHeight.
	s := &Syncer{startHeight: 535667, currentHeight: 535667}
	if got := s.rebuildLowerBoundLocked(); got != 0 {
		t.Fatalf("restart boundary lower bound = %d, want 0", got)
	}
	s = &Syncer{startHeight: 100, currentHeight: 535667}
	if got := s.rebuildLowerBoundLocked(); got != 100 {
		t.Fatalf("normal lower bound = %d, want 100", got)
	}
}
