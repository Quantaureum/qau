// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// TestGetProposerForSlot_SeedRefreshDuringLockGap pins the RUN-13 invariant:
// a shuffle computed before a concurrent SetEpochVRFAccumulator commit must
// not be stored back into the cache after the commit invalidated it. The
// test hook runs in the exact lock gap between the read-locked computation
// and the write-locked cache store, commits the epoch-2 VRF accumulator, and
// then lets the getter proceed. Post-fix the freshness guard sees the seed
// changed and recomputes; pre-fix the stale-seed permutation is cached.
func TestGetProposerForSlot_SeedRefreshDuringLockGap(t *testing.T) {
	const n = 40
	const epoch = uint64(2)
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	// Epoch 2 is cold until epoch-0 accumulator is committed.
	finalAcc := types.Hash{0xaa, 0xbb, 0xcc}
	prevHook := proposerShuffleStoreHook
	proposerShuffleStoreHook = func() {
		proposerShuffleStoreHook = nil
		qpos.SetEpochVRFAccumulator(0, finalAcc)
	}
	t.Cleanup(func() { proposerShuffleStoreHook = prevHook })

	slot := epoch * SlotsPerEpoch
	if _, err := qpos.GetProposerForSlot(slot); err != nil {
		t.Fatalf("GetProposerForSlot(%d) failed: %v", slot, err)
	}

	qpos.mu.RLock()
	stored := append([]int(nil), qpos.shuffleCache[epoch]...)
	fresh, cold := qpos.computeDeterministicShuffleForEpoch(epoch, n)
	qpos.mu.RUnlock()
	if cold {
		t.Fatal("shuffle for epoch 2 still computed from cold seed after accumulator commit")
	}
	if len(stored) != len(fresh) {
		t.Fatalf("cached shuffle len=%d, want %d", len(stored), len(fresh))
	}
	for i := range fresh {
		if stored[i] != fresh[i] {
			t.Fatalf("stale-seed shuffle was cached for epoch %d: index %d = %d, fresh-seed permutation = %d",
				epoch, i, stored[i], fresh[i])
		}
	}
}
