// Quantaureum Node source, version 1.0.0.
package rollup

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-05 batch r5-qau-b
// (rollup/sequencer-failover-liveness-gate-unfed): a node that has never
// observed a batch from the current sequencer (zero observation clock) must
// not take over as failover sequencer while the current sequencer may be
// live. Once silence evidence exists, failover still triggers.
func TestRun05QauB_ZeroObservationClockBlocksFailover(t *testing.T) {
	cfg := DefaultRollupConfig()
	cfg.BlockTime = 50 * time.Millisecond
	cfg.SequencerTimeout = 3

	local := types.Address{0xE1}
	current := types.Address{0xE2}
	elector := &mockSequencerElector{current: current, next: local}

	engine, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine: %v", err)
	}
	engine.SetSequencerElector(elector)
	engine.SetLocalAddress(local)

	if engine.shouldBuildBatch() {
		t.Fatal("non-current node must not build before timeout")
	}

	engine.mu.Lock()
	engine.missedBatchCount = cfg.SequencerTimeout * 2
	clock := engine.lastObservedBatchTime
	engine.mu.Unlock()
	if !clock.IsZero() {
		t.Fatalf("precondition: expected zero observation clock, got %v", clock)
	}

	if engine.shouldBuildBatch() {
		t.Fatal("failover fired with a zero observation clock — next sequencer takes over while current sequencer may be live")
	}

	engine.mu.Lock()
	engine.lastObservedBatchTime = time.Now().Add(-time.Hour)
	engine.mu.Unlock()
	if !engine.shouldBuildBatch() {
		t.Fatal("failover did not trigger after observed silence exceeded the timeout window")
	}
}
