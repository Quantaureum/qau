// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// TestGetCommitteeForSlot_SeedRefreshDuringLockGap verifies that a committee
// computed before a concurrent SetEpochVRFAccumulator commit is not cached as
// the committee for the slot.
func TestGetCommitteeForSlot_SeedRefreshDuringLockGap(t *testing.T) {
	const n = 40
	const epoch = uint64(2)
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	finalAcc := types.Hash{0xaa, 0xbb, 0xcc}
	prevHook := committeeCacheStoreHook
	committeeCacheStoreHook = func() {
		committeeCacheStoreHook = nil
		qpos.SetEpochVRFAccumulator(0, finalAcc)
	}
	t.Cleanup(func() { committeeCacheStoreHook = prevHook })

	slot := epoch * SlotsPerEpoch
	committee, err := qpos.GetCommitteeForSlot(slot)
	if err != nil {
		t.Fatalf("GetCommitteeForSlot(%d) failed: %v", slot, err)
	}
	if len(committee) == 0 {
		t.Fatal("empty committee returned")
	}

	qpos.mu.RLock()
	_, cold := qpos.epochSeedLocked(epoch)
	qpos.mu.RUnlock()
	if cold {
		t.Fatal("epoch seed still cold after accumulator commit")
	}

	// Recompute the expected committee from the settled seed and compare.
	qpos.mu.Lock()
	delete(qpos.committeeCache, slot)
	qpos.mu.Unlock()
	expected, err := qpos.GetCommitteeForSlot(slot)
	if err != nil {
		t.Fatalf("second GetCommitteeForSlot failed: %v", err)
	}
	if len(committee) != len(expected) {
		t.Fatalf("committee size changed across seed refresh: got %d, want %d", len(committee), len(expected))
	}
	for i := range expected {
		if expected[i] == nil || committee[i] == nil || expected[i].Address != committee[i].Address {
			t.Fatalf("committee member %d differs from post-refresh seed committee", i)
		}
	}
}
