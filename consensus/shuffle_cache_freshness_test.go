// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// Regression tests for the shuffle-cache freshness fix:
// GetCommitteeForSlot / GetProposerForSlot captured the validator-set size
// under RLock and re-stored shuffleCache[epoch] after a concurrent in-place
// AddStakingValidator (pointer unchanged, ValidatorCount changed) had cleared
// the caches — re-polluting the cache with a permutation of the stale length
// for the rest of the epoch. The fix re-validates freshness under the write
// lock (re-derives the snapshot and recomputes when the set changed) and
// treats any cached shuffle whose length differs from the live count as a
// miss (self-healing).

// pinGenesisTimeForCacheTest pins genesis time to now so that
// evictStaleShuffleCacheLocked's wall-clock epoch is 0 and freshly stored
// epoch-0 entries survive eviction. With genesis time unset, GetGenesisTime
// returns 0 while the eviction path computes a huge epoch from the Unix
// epoch and deletes every stored entry immediately.
func pinGenesisTimeForCacheTest(t *testing.T) {
	t.Helper()
	if err := SetGenesisTime(time.Now().Unix()); err != nil {
		t.Skipf("SetGenesisTime failed (likely frozen by a prior test): %v", err)
	}
	t.Cleanup(func() {
		_ = SetGenesisTime(time.Now().Unix())
	})
}

// TestShuffleCacheFreshness_Committee_StaleLengthEntryRecomputed pins the
// committee-path invariant: a shuffleCache entry whose length does not match
// the live validator count must be recomputed (not consumed) by
// GetCommitteeForSlot. Pre-fix, the entry was consumed as-is and left in
// place, so committees for the rest of the epoch were derived from a
// permutation that did not cover the current set.
func TestShuffleCacheFreshness_Committee_StaleLengthEntryRecomputed(t *testing.T) {
	const n = 40 // > SlotsPerEpoch(32) to exercise the shuffle path
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	const slot = uint64(0)
	epoch := SlotToEpoch(slot)

	// Simulate the residue of the pre-fix race: a shuffleCache entry whose
	// length reflects an OLD validator-set size (the in-place append case
	// leaves the set pointer unchanged, so the R38-P1-10 pointer guard alone
	// could not reject it).
	stale := make([]int, n-1)
	for i := range stale {
		stale[i] = i
	}
	qpos.mu.Lock()
	qpos.shuffleCache[epoch] = stale
	qpos.mu.Unlock()

	if _, err := qpos.GetCommitteeForSlot(slot); err != nil {
		t.Fatalf("GetCommitteeForSlot(%d) failed: %v", slot, err)
	}

	qpos.mu.RLock()
	entry := qpos.shuffleCache[epoch]
	qpos.mu.RUnlock()
	if len(entry) != n {
		t.Fatalf("stale-length shuffleCache entry was not recomputed: len=%d, want %d", len(entry), n)
	}
}

// TestShuffleCacheFreshness_Proposer_StaleLengthEntryReplaced pins the
// proposer-path invariant: a shuffleCache entry whose length does not match
// the live validator count must be treated as a miss by GetProposerForSlot
// and replaced with a permutation of the live count. Pre-fix, the entry was
// consumed as-is (index modulo-wrap over the stale length) and never repaired.
func TestShuffleCacheFreshness_Proposer_StaleLengthEntryReplaced(t *testing.T) {
	const n = 40
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	const slot = uint64(0)
	epoch := SlotToEpoch(slot)

	stale := make([]int, n-1)
	for i := range stale {
		stale[i] = i
	}
	qpos.mu.Lock()
	qpos.shuffleCache[epoch] = stale
	qpos.mu.Unlock()

	if _, err := qpos.GetProposerForSlot(slot); err != nil {
		t.Fatalf("GetProposerForSlot(%d) failed: %v", slot, err)
	}

	qpos.mu.RLock()
	entry := qpos.shuffleCache[epoch]
	qpos.mu.RUnlock()
	if len(entry) != n {
		t.Fatalf("stale-length shuffleCache entry was not replaced: len=%d, want %d", len(entry), n)
	}
}

// TestShuffleCacheFreshness_ConcurrentMutationStorm exercises the real race
// end-to-end: readers hammer GetCommitteeForSlot / GetProposerForSlot while
// AddStakingValidator mutates the set in place (pointer unchanged) and clears
// the caches. Every AddStakingValidator clears both caches, so any entry
// surviving the storm must have been stored AFTER the last mutation and thus
// be a permutation of exactly the FINAL validator count. Pre-fix, a reader
// holding a pre-mutation snapshot could re-store a stale-length shuffle after
// the clear; the fix's write-locked freshness re-validation makes that
// impossible under ANY interleaving, so the post-condition below is
// deterministic (no sleeps-or-luck dependence).
func TestShuffleCacheFreshness_ConcurrentMutationStorm(t *testing.T) {
	const n0 = 40
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n0))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	const mutations = 60
	const readers = 8

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				s := uint64(i % 4)
				_, _ = qpos.GetCommitteeForSlot(s)
				_, _ = qpos.GetProposerForSlot(s)
			}
		}()
	}

	// In-place appends with addresses disjoint from the base set (the helper
	// uses addr[0]=byte(i+1) for i in [0,40), so 0x80+ is safe).
	for i := 0; i < mutations; i++ {
		var addr types.Address
		addr[0] = byte(0x80 + i) // #nosec G115 -- i < 60, no overflow
		if !qpos.AddStakingValidator(addr, big.NewInt(1000)) {
			close(stop)
			wg.Wait()
			t.Fatalf("AddStakingValidator(%d) returned false", i)
		}
		time.Sleep(2 * time.Millisecond) // widen the snapshot-vs-store windows
	}

	close(stop)
	wg.Wait()

	qpos.mu.RLock()
	finalN := qpos.validators.ValidatorCount()
	bad := 0
	for e, entry := range qpos.shuffleCache {
		if len(entry) != finalN {
			bad++
			t.Errorf("epoch %d: shuffleCache entry len=%d, want %d (stale-n store survived)", e, len(entry), finalN)
		}
	}
	qpos.mu.RUnlock()
	if bad == 0 && finalN != n0+mutations {
		t.Fatalf("unexpected final validator count %d, want %d", finalN, n0+mutations)
	}
}

// TestShuffleCacheFreshness_ShuffleValidators_StaleLengthEntryReplaced pins
// the ShuffleValidators-path invariant: a shuffleCache entry whose length
// does not match the live validator count must be treated as a miss and
// replaced with a permutation of the live count, and the RETURNED slice must
// cover the live set. Pre-fix, ShuffleValidators (a) read the set pointer and
// its size before acquiring q.mu (racing updateValidatorSet's swap) and (b)
// used an exists-only cache guard, so it consumed a stale-LENGTH entry as-is
// and re-stored it, re-polluting the cache after a concurrent clear.
func TestShuffleCacheFreshness_ShuffleValidators_StaleLengthEntryReplaced(t *testing.T) {
	const n = 40
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	const epoch = uint64(0)

	stale := make([]int, n-1)
	for i := range stale {
		stale[i] = i
	}
	qpos.mu.Lock()
	qpos.shuffleCache[epoch] = stale
	qpos.mu.Unlock()

	got := qpos.ShuffleValidators(epoch)
	if len(got) != n {
		t.Fatalf("ShuffleValidators returned a stale-length shuffle: len=%d, want %d", len(got), n)
	}
	seen := make(map[int]bool, n)
	for _, idx := range got {
		if idx < 0 || idx >= n {
			t.Fatalf("ShuffleValidators returned out-of-range index %d for set size %d", idx, n)
		}
		if seen[idx] {
			t.Fatalf("ShuffleValidators returned duplicate index %d (not a permutation)", idx)
		}
		seen[idx] = true
	}

	qpos.mu.RLock()
	entry := qpos.shuffleCache[epoch]
	qpos.mu.RUnlock()
	if len(entry) != n {
		t.Fatalf("stale-length shuffleCache entry was not replaced: len=%d, want %d", len(entry), n)
	}
}

// TestShuffleCacheFreshness_ShuffleValidators_ConcurrentMutationStorm gives
// ShuffleValidators the same storm coverage as the getter paths: readers
// hammer ShuffleValidators while AddStakingValidator mutates the set in place
// and clears the caches. Any entry surviving the storm must have been stored
// AFTER the last mutation and thus be a permutation of exactly the FINAL
// validator count — the write-locked snapshot makes the stale-n store
// impossible under ANY interleaving, so the post-condition is deterministic.
// Pre-fix, ShuffleValidators dereferenced q.validators without q.mu (data
// race with updateValidatorSet's pointer swap) and could re-store a stale-n
// shuffle after the clear.
func TestShuffleCacheFreshness_ShuffleValidators_ConcurrentMutationStorm(t *testing.T) {
	const n0 = 40
	pinGenesisTimeForCacheTest(t)
	qpos, err := NewQPOS(createTestValidatorSet(t, n0))
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	qpos.InitChambers()

	const mutations = 60
	const readers = 8

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = qpos.ShuffleValidators(0)
			}
		}()
	}

	// In-place appends with addresses disjoint from the base set (the helper
	// uses addr[0]=byte(i+1) for i in [0,40), so 0x80+ is safe).
	for i := 0; i < mutations; i++ {
		var addr types.Address
		addr[0] = byte(0x80 + i) // #nosec G115 -- i < 60, no overflow
		if !qpos.AddStakingValidator(addr, big.NewInt(1000)) {
			close(stop)
			wg.Wait()
			t.Fatalf("AddStakingValidator(%d) returned false", i)
		}
		time.Sleep(2 * time.Millisecond) // widen the snapshot-vs-store windows
	}

	close(stop)
	wg.Wait()

	qpos.mu.RLock()
	finalN := qpos.validators.ValidatorCount()
	for e, entry := range qpos.shuffleCache {
		if len(entry) != finalN {
			t.Errorf("epoch %d: shuffleCache entry len=%d, want %d (stale-n store survived)", e, len(entry), finalN)
		}
	}
	qpos.mu.RUnlock()
	if finalN != n0+mutations {
		t.Fatalf("unexpected final validator count %d, want %d", finalN, n0+mutations)
	}
}
