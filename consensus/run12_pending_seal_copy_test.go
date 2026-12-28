// Quantaureum Node source, version 1.0.0.
package consensus

import "testing"

// Regression test for
// qau/consensus/qtd_finality.go:GetPendingSeal-returns-live-partialsigs-map
// (fresh-2026-12-16 run-12): GetPendingSeal must deep-copy PartialSigs so
// callers cannot read or mutate the live map outside qfs.mu.
func TestRun12GetPendingSealCopiesPartialSigs(t *testing.T) {
	live := map[int][]byte{
		1: {0x01, 0x02},
		2: {0x03, 0x04},
	}
	qfs := &QTDFinalityState{
		pendingSeals: map[uint64]*PendingSeal{
			9: {Slot: 9, PartialSigs: live},
		},
	}

	snap := qfs.GetPendingSeal(9)
	if snap == nil {
		t.Fatal("GetPendingSeal returned nil")
	}
	if len(snap.PartialSigs) != 2 {
		t.Fatalf("snapshot PartialSigs len = %d, want 2", len(snap.PartialSigs))
	}

	// Mutating the snapshot map and its slices must not touch the live map.
	delete(snap.PartialSigs, 1)
	snap.PartialSigs[2][0] = 0xFF
	if len(live) != 2 {
		t.Fatalf("mutating snapshot changed live map length: %d", len(live))
	}
	if live[1] == nil || live[2][0] != 0x03 {
		t.Fatalf("mutating snapshot changed live PartialSigs data: %+v", live)
	}

	// A pending seal with no partial signatures must keep a nil/empty map.
	qfs.pendingSeals[10] = &PendingSeal{Slot: 10}
	if got := qfs.GetPendingSeal(10); got.PartialSigs != nil {
		t.Fatalf("nil PartialSigs copied as non-nil: %+v", got.PartialSigs)
	}
}
