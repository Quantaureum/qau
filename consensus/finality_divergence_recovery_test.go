package consensus

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// TestFinalityDivergenceRecovery_LaggingNodeAcceptsNewerSource reproduces the
// cluster finality stall caused by diverged justified checkpoints:
//
//   - Node A is justified at epoch 99, node B at epoch 80.
//   - A's attestations carry Source.Epoch=99; B's local justifiedEpoch is 80.
//   - With the old "Source.Epoch > q.justifiedEpoch => skip" rule, B discarded
//     every vote from the leading group and never justified again.
//
// After R101 backfills the canonical source roots within the retention
// window, B must count the signatures, justify the previous epoch, and then
// finalize the previous justified checkpoint on the following epoch.
func TestFinalityDivergenceRecovery_LaggingNodeAcceptsNewerSource(t *testing.T) {
	gt := int64(1788110700)
	q := r101SetupQPOS(t, gt)
	rootFn := func(e uint64) types.Hash { return types.Hash{0xcc, byte(e), byte(e >> 8)} }

	// Simulate the lagging node's stale persisted checkpoints while the
	// canonical chain has advanced to epoch 101.
	const (
		localJustified  = uint64(80)
		localFinalized  = uint64(79)
		leaderJustified = uint64(99)
		headEpoch       = uint64(101)
	)
	q.mu.Lock()
	q.justifiedEpoch = localJustified
	q.justifiedRoot = rootFn(localJustified)
	q.finalizedEpoch = localFinalized
	q.finalizedRoot = rootFn(localFinalized)
	q.mu.Unlock()

	// Startup R101 backfill installs the canonical boundary roots for the
	// retained window (including the leader's source epoch 99).
	roots := make(map[uint64]types.Hash)
	for e := localFinalized; e <= headEpoch; e++ {
		roots[e] = rootFn(e)
	}
	if applied := q.BackfillEpochRoots(roots); applied == 0 {
		t.Fatal("BackfillEpochRoots applied no roots")
	}
	if !q.HasEpochRoot(leaderJustified) {
		t.Fatalf("backfill did not install leader source epoch %d", leaderJustified)
	}

	// Four of six validators (>= 2/3 weight) vote target epoch 100 with
	// Source.Epoch=99 — higher than this node's local justified epoch 80.
	prevEpoch := headEpoch - 1
	attSlot := EpochStartSlot(prevEpoch)
	q.mu.Lock()
	for vi := 0; vi < 4; vi++ {
		q.attestations[attSlot] = append(q.attestations[attSlot], &Attestation{
			Slot:            attSlot,
			BeaconBlockRoot: rootFn(prevEpoch),
			Source:          AttestationCheckpoint{Epoch: leaderJustified, Root: rootFn(leaderJustified)},
			Target:          AttestationCheckpoint{Epoch: prevEpoch, Root: rootFn(prevEpoch)},
			ValidatorIndex:  vi,
		})
	}
	q.slotBlockRoots[attSlot] = rootFn(prevEpoch)
	q.mu.Unlock()

	q.SetLastKnownBlockTime(gt + int64((headEpoch*SlotsPerEpoch+10)*12))
	j, f, _ := q.CheckFinality()
	if j != prevEpoch {
		t.Fatalf("lagging node did not justify prevEpoch: justified=%d want %d (finalized=%d)", j, prevEpoch, f)
	}

	// Next epoch: the now-justified checkpoint 100 is finalized.
	nextEpoch := headEpoch + 1
	nextPrev := nextEpoch - 1
	q.SetEpochBlockRoot(nextPrev, rootFn(nextPrev))
	nextSlot := EpochStartSlot(nextPrev)
	q.mu.Lock()
	for vi := 0; vi < 4; vi++ {
		q.attestations[nextSlot] = append(q.attestations[nextSlot], &Attestation{
			Slot:            nextSlot,
			BeaconBlockRoot: rootFn(nextPrev),
			Source:          AttestationCheckpoint{Epoch: prevEpoch, Root: rootFn(prevEpoch)},
			Target:          AttestationCheckpoint{Epoch: nextPrev, Root: rootFn(nextPrev)},
			ValidatorIndex:  vi,
		})
	}
	q.slotBlockRoots[nextSlot] = rootFn(nextPrev)
	q.mu.Unlock()
	q.SetLastKnownBlockTime(gt + int64((nextEpoch*SlotsPerEpoch+10)*12))
	j, f, _ = q.CheckFinality()
	if j != nextPrev {
		t.Fatalf("justified did not advance: got %d want %d", j, nextPrev)
	}
	if f != prevEpoch {
		t.Fatalf("finalized did not advance to previous justified checkpoint: got %d want %d", f, prevEpoch)
	}
}
