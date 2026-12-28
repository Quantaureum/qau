// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// TestR8QauA_CommitteeRefresh_FullSetShortcutAfterShrink pins the write-lock
// freshness branch of GetCommitteeForSlot. GetCommitteeForSlot snapshots the
// validator set under RLock and, on a cache miss above SlotsPerEpoch, takes
// the write lock to re-validate freshness. When a concurrent
// RemoveStakingValidator shrinks the live set to <= SlotsPerEpoch between the
// snapshot and the write lock, the refreshed snapshot must still take the
// full-set shortcut instead of falling through to the sampled committee
// (which floors at 3 members for n<=32).
//
// Pre-fix, the refreshed n=32 fell through to legacySampledCommittee and a
// 3-member committee was cached in committeeCache for the slot.
func TestR8QauA_CommitteeRefresh_FullSetShortcutAfterShrink(t *testing.T) {
	const base = int(SlotsPerEpoch) + 1 // 33: snapshot above the shortcut, shrink -> 32
	pinGenesisTimeForCacheTest(t)

	qpos, err := NewQPOS(createTestValidatorSet(t, base))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var slotCtr uint64
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := atomic.AddUint64(&slotCtr, 1)
				_, _ = qpos.GetCommitteeForSlot(s)
			}
		}()
	}

	// Victim: the last validator created by createTestValidatorSet
	// (addr[0] = n, addr[1] = 0). Removing it shrinks the set 33 -> 32.
	var victim types.Address
	victim[0] = byte(base)
	victim[1] = byte(base >> 8)

	deadline := time.Now().Add(5 * time.Second)
	violated := false
	for round := 0; round < 200 && time.Now().Before(deadline) && !violated; round++ {
		// Let readers snapshot the set at n=33.
		time.Sleep(time.Millisecond)
		// Shrink to 32 while readers are mid-call: their stale n=33 snapshot
		// then enters the write-lock freshness branch with n=32.
		if !qpos.RemoveStakingValidator(victim) {
			t.Fatalf("RemoveStakingValidator round %d returned false", round)
		}
		time.Sleep(100 * time.Microsecond)

		// After the removal the live set is 32, so the only correct result is
		// the full set (32). A cache entry of the sampled 3-member committee
		// was stored from the stale snapshot and is the bug.
		qpos.mu.RLock()
		for slot, committee := range qpos.committeeCache {
			if len(committee) != int(SlotsPerEpoch) {
				violated = true
				t.Errorf("round %d: committeeCache[%d] has %d members, want full set of %d",
					round, slot, len(committee), int(SlotsPerEpoch))
			}
		}
		qpos.mu.RUnlock()

		if !qpos.AddStakingValidator(victim, big.NewInt(1000)) {
			t.Fatalf("AddStakingValidator round %d returned false", round)
		}
	}

	close(stop)
	wg.Wait()
}
