// Quantaureum Node source, version 1.0.0.
package node

import (
	"context"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// R118-ETH-LIVENESS / R118-SLOT-WAIT regression tests (2026-12-21).

func r118LiveList(n int) []consensus.ValidatorLivenessEntry {
	out := make([]consensus.ValidatorLivenessEntry, n)
	for i := range out {
		out[i] = consensus.ValidatorLivenessEntry{Address: types.Address{byte(i + 1)}, Active: true}
	}
	return out
}

// r118Census encodes an attestation census frame listing the given validator
// indices (one attestation each) in the header wire format.
func r118Census(indices ...int) []byte {
	atts := make([]*consensus.Attestation, 0, len(indices))
	for _, idx := range indices {
		atts = append(atts, &consensus.Attestation{
			Slot:           1,
			ValidatorIndex: idx,
			Signature:      []byte{1, 2, 3},
		})
	}
	return consensus.SerializeAttestationCensus(atts, nil)
}

// r118PutChain stores one block per height 0..tip with slot mapping supplied
// by slotOf; censusAt returns the Header.Attestations payload for a height.
func r118PutChain(t *testing.T, bs *block.BlockStore, tip uint64, slotOf func(h uint64) uint64, censusAt func(h uint64) []byte) {
	t.Helper()
	for h := uint64(0); h <= tip; h++ {
		blk := &encoding.Block{Header: &encoding.BlockHeader{
			Height: h,
			Slot:   slotOf(h),
		}}
		if censusAt != nil {
			blk.Header.Attestations = censusAt(h)
		}
		if err := bs.PutBlock(blk); err != nil {
			t.Fatalf("PutBlock height %d: %v", h, err)
		}
	}
}

// TestR118_ResolverReadsBoundaryCensus: the resolver finds the epoch's
// census in the header of the boundary block (first slot of the next epoch),
// resolves ValidatorIndex through the canonical order, and returns nil when
// the boundary block is beyond the tip.
func TestR118_ResolverReadsBoundaryCensus(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	live := r118LiveList(4)
	const tip = 100
	boundary := consensus.EpochStartSlot(3) // 96: carries epoch 2's census
	r118PutChain(t, bs, tip, func(h uint64) uint64 { return h }, func(h uint64) []byte {
		if h == boundary {
			return r118Census(0, 1, 2)
		}
		return nil
	})

	r := newProposerLivenessResolver(bs)
	got := r.AttestedAddresses(2, live)
	if len(got) != 3 {
		t.Fatalf("epoch 2: expected 3 attested addresses, got %d (%v)", len(got), got)
	}
	for i := 0; i < 3; i++ {
		if _, ok := got[live[i].Address]; !ok {
			t.Fatalf("epoch 2: attested validator %d missing from set", i)
		}
	}
	if _, ok := got[live[3].Address]; ok {
		t.Fatalf("epoch 2: unattested validator 3 present in set")
	}

	// Epoch 3's boundary slot is 128 > tip 100: no evidence yet.
	if got := r.AttestedAddresses(3, live); got != nil {
		t.Fatalf("epoch 3: expected nil evidence beyond tip, got %v", got)
	}
}

// TestR118_ResolverMissingAndMalformedCensus: a missed boundary slot, an
// empty header field and a malformed census payload all yield nil
// (unavailable -> gate fails open); a valid empty census frame yields an
// empty non-nil set.
func TestR118_ResolverMissingAndMalformedCensus(t *testing.T) {
	live := r118LiveList(4)
	boundary := consensus.EpochStartSlot(3) // 96

	t.Run("boundary-slot-missed", func(t *testing.T) {
		bs := block.NewBlockStore(db.NewMemDB())
		// One block per slot except slot 96: heights above 95 are shifted by +1.
		r118PutChain(t, bs, 100, func(h uint64) uint64 {
			if h >= boundary {
				return h + 1
			}
			return h
		}, func(h uint64) []byte { return nil })
		r := newProposerLivenessResolver(bs)
		if got := r.AttestedAddresses(2, live); got != nil {
			t.Fatalf("expected nil for missed boundary slot, got %v", got)
		}
	})

	t.Run("empty-header-field", func(t *testing.T) {
		bs := block.NewBlockStore(db.NewMemDB())
		r118PutChain(t, bs, 100, func(h uint64) uint64 { return h }, func(h uint64) []byte { return nil })
		r := newProposerLivenessResolver(bs)
		if got := r.AttestedAddresses(2, live); got != nil {
			t.Fatalf("expected nil for empty census field, got %v", got)
		}
	})

	t.Run("malformed-census", func(t *testing.T) {
		bs := block.NewBlockStore(db.NewMemDB())
		r118PutChain(t, bs, 100, func(h uint64) uint64 { return h }, func(h uint64) []byte {
			if h == boundary {
				return []byte{1, 2, 3}
			}
			return nil
		})
		r := newProposerLivenessResolver(bs)
		if got := r.AttestedAddresses(2, live); got != nil {
			t.Fatalf("expected nil for malformed census, got %v", got)
		}
	})

	t.Run("empty-census-frame-is-evidence", func(t *testing.T) {
		bs := block.NewBlockStore(db.NewMemDB())
		r118PutChain(t, bs, 100, func(h uint64) uint64 { return h }, func(h uint64) []byte {
			if h == boundary {
				return make([]byte, 8) // proposerCount=0 + attCount=0
			}
			return nil
		})
		r := newProposerLivenessResolver(bs)
		got := r.AttestedAddresses(2, live)
		if got == nil || len(got) != 0 {
			t.Fatalf("expected empty non-nil set for empty census frame, got %v", got)
		}
	})
}

// TestR118_ResolverCacheInvalidation: evidence is cached per epoch; after a
// fork rollback replaces the boundary block, Invalidate drops the stale
// entry and the resolver re-reads the new canonical census.
func TestR118_ResolverCacheInvalidation(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	live := r118LiveList(4)
	boundary := consensus.EpochStartSlot(3) // 96
	const tip = 100
	put := func(attested []int) {
		r118PutChain(t, bs, tip, func(h uint64) uint64 { return h }, func(h uint64) []byte {
			if h == boundary {
				return r118Census(attested...)
			}
			return nil
		})
	}
	put([]int{0, 1, 2})

	r := newProposerLivenessResolver(bs)
	if got := r.AttestedAddresses(2, live); len(got) != 3 {
		t.Fatalf("initial evidence: expected 3 addresses, got %d", len(got))
	}

	// Roll back to just below the boundary and store an alternative branch
	// whose boundary census lists only validators 0 and 1.
	if _, err := bs.DeleteBlocksFromHeight(boundary); err != nil {
		t.Fatalf("DeleteBlocksFromHeight: %v", err)
	}
	put([]int{0, 1})

	// Stale cache still serves the old branch until invalidated.
	if got := r.AttestedAddresses(2, live); len(got) != 3 {
		t.Fatalf("expected cached stale evidence (3 addresses), got %d", len(got))
	}
	r.Invalidate()
	if got := r.AttestedAddresses(2, live); len(got) != 2 {
		t.Fatalf("after Invalidate: expected 2 addresses from new branch, got %d", len(got))
	}
}

// TestR118_ResolverFeedsQPOSLivenessGate is the end-to-end node-side check:
// a resolver over a synthetic chain with two epoch-boundary censuses feeds
// QPOS's liveness gate, and the validator absent from both censuses is never
// elected in the activation epoch (block path and census path agree).
func TestR118_ResolverFeedsQPOSLivenessGate(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	vals := make([]*consensus.Validator, 4)
	for i := range vals {
		vals[i] = &consensus.Validator{
			Address: types.Address{byte(i + 1)},
			Stake:   big.NewInt(1000),
			Active:  true,
		}
	}
	vs, err := consensus.NewValidatorSet(vals)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q, err := consensus.NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	q.SetGenesisRoot(types.Hash{0x42})

	const activation = uint64(5)
	q.SetProposerLivenessActivation(activation)

	// Evidence epochs for target epoch 5: 3 and 2. Their boundary blocks sit
	// at the first slots of epochs 4 and 3 (slots 128 and 96). Validator 3
	// (address 0x04) attested in neither.
	b3 := consensus.EpochStartSlot(4) // 128 -> census of epoch 3
	b2 := consensus.EpochStartSlot(3) // 96  -> census of epoch 2
	r118PutChain(t, bs, 160, func(h uint64) uint64 { return h }, func(h uint64) []byte {
		if h == b2 || h == b3 {
			return r118Census(0, 1, 2)
		}
		return nil
	})

	resolver := newProposerLivenessResolver(bs)
	q.SetAttestationLivenessProvider(resolver.AttestedAddresses)
	dead := vals[3].Address

	for slot := activation * consensus.SlotsPerEpoch; slot < (activation+1)*consensus.SlotsPerEpoch; slot++ {
		p, err := q.GetProposerForSlot(slot)
		if err != nil {
			t.Fatalf("slot %d: %v", slot, err)
		}
		if p.Address == dead {
			t.Fatalf("slot %d: validator absent from both censuses was elected", slot)
		}
		idx := q.GetProposerIndexForSlot(slot)
		if want := q.GetValidatorSet().GetValidatorIndex(p.Address); idx != want {
			t.Fatalf("slot %d: census proposer index %d != elected index %d", slot, idx, want)
		}
	}

	// Count elections: 32 slots split over 3 live validators, all elected.
	seen := make(map[types.Address]int)
	for slot := activation * consensus.SlotsPerEpoch; slot < (activation+1)*consensus.SlotsPerEpoch; slot++ {
		p, err := q.GetProposerForSlot(slot)
		if err != nil {
			t.Fatalf("slot %d: %v", slot, err)
		}
		seen[p.Address]++
	}
	for i := 0; i < 3; i++ {
		if seen[vals[i].Address] == 0 {
			t.Fatalf("live validator %d was never elected in the epoch", i)
		}
	}
}

// TestR118_SlotReadinessBlocker pins the pure slot-boundary readiness
// decision: transients (brief syncing, first peer status, small stale-tip
// gap) are waited for; a real sync gap is abandoned immediately.
func TestR118_SlotReadinessBlocker(t *testing.T) {
	cases := []struct {
		name     string
		st       slotReadinessState
		ready    bool
		hopeless bool
	}{
		{
			name:  "no-syncer-is-ready",
			st:    slotReadinessState{hasSyncer: false},
			ready: true,
		},
		{
			name: "in-sync",
			st: slotReadinessState{
				hasSyncer: true, peers: 5, peerStatusKnown: true, highestKnown: 100, tipHeight: 100,
			},
			ready: true,
		},
		{
			name: "transient-syncing-gap-1",
			st: slotReadinessState{
				hasSyncer: true, syncing: true, peers: 5, peerStatusKnown: true, highestKnown: 101, tipHeight: 100,
			},
		},
		{
			name: "transient-syncing-same-height",
			st: slotReadinessState{
				hasSyncer: true, syncing: true, peers: 5, peerStatusKnown: true, highestKnown: 100, tipHeight: 100,
			},
		},
		{
			name: "stale-tip-small-gap",
			st: slotReadinessState{
				hasSyncer: true, peers: 5, peerStatusKnown: true, highestKnown: 102, tipHeight: 100,
			},
		},
		{
			name: "stale-tip-at-max-gap-still-transient",
			st: slotReadinessState{
				hasSyncer: true, peers: 5, peerStatusKnown: true,
				highestKnown: 100 + slotReadinessMaxGap, tipHeight: 100,
			},
		},
		{
			name: "real-sync-gap-beyond-max",
			st: slotReadinessState{
				hasSyncer: true, syncing: true, peers: 5, peerStatusKnown: true,
				highestKnown: 100 + slotReadinessMaxGap + 1, tipHeight: 100,
			},
			hopeless: true,
		},
		{
			name: "peers-connected-without-peer-status",
			st: slotReadinessState{
				hasSyncer: true, peers: 2, peerStatusKnown: false, highestKnown: 100, tipHeight: 100,
			},
		},
		{
			name: "no-peers-no-status-is-not-a-blocker",
			st: slotReadinessState{
				hasSyncer: true, peers: 0, peerStatusKnown: false, highestKnown: 100, tipHeight: 100,
			},
			ready: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blocker, hopeless := slotReadinessBlocker(tc.st)
			if tc.ready {
				if blocker != "" || hopeless {
					t.Fatalf("expected ready, got blocker=%q hopeless=%v", blocker, hopeless)
				}
				return
			}
			if blocker == "" {
				t.Fatalf("expected a blocker reason, got ready")
			}
			if hopeless != tc.hopeless {
				t.Fatalf("hopeless=%v, want %v (blocker=%q)", hopeless, tc.hopeless, blocker)
			}
		})
	}
}

// r118SlotWaitFixture builds a minimal BlockProducer/Node/Syncer trio for
// waitForSlotReadiness: store tip at height tipHeight, syncer state set by
// the caller via the returned setter.
func r118SlotWaitFixture(t *testing.T, tipHeight uint64) (*BlockProducer, func(syncing bool, highest uint64, peerStatus bool)) {
	t.Helper()
	bs := block.NewBlockStore(db.NewMemDB())
	r118PutChain(t, bs, tipHeight, func(h uint64) uint64 { return h }, nil)
	syncer := NewSyncer(nil, bs, nil, nil, 1668)
	syncer.mu.Lock()
	syncer.currentHeight = tipHeight
	syncer.highestKnown = tipHeight
	syncer.peerStatusReceived = true
	syncer.mu.Unlock()
	node := &Node{
		syncer:       syncer,
		currentBlock: &encoding.Block{Header: &encoding.BlockHeader{Height: tipHeight, Slot: tipHeight}},
	}
	bp := &BlockProducer{node: node, ctx: context.Background()}
	set := func(syncing bool, highest uint64, peerStatus bool) {
		syncer.mu.Lock()
		syncer.syncing = syncing
		syncer.highestKnown = highest
		syncer.peerStatusReceived = peerStatus
		syncer.mu.Unlock()
	}
	return bp, set
}

// TestR118_SlotWaitClearsTransientAndAbandonsRealSync: the wait returns true
// once a transient syncing flag clears (and returns immediately when already
// ready), and returns false at once for a real sync gap instead of burning
// the slot budget.
func TestR118_SlotWaitClearsTransientAndAbandonsRealSync(t *testing.T) {
	tip := uint64(50)

	t.Run("already-ready", func(t *testing.T) {
		bp, _ := r118SlotWaitFixture(t, tip)
		start := time.Now()
		if !bp.waitForSlotReadiness(100) {
			t.Fatalf("expected ready")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("ready path took %v, expected immediate", d)
		}
	})

	t.Run("transient-clears", func(t *testing.T) {
		bp, set := r118SlotWaitFixture(t, tip)
		set(true, tip, false) // syncing + no peer status yet
		go func() {
			time.Sleep(200 * time.Millisecond)
			set(false, tip, true)
		}()
		start := time.Now()
		if !bp.waitForSlotReadiness(100) {
			t.Fatalf("expected wait to observe the transient clearing")
		}
		if d := time.Since(start); d >= slotReadinessWait {
			t.Fatalf("wait took %v, expected well under %v", d, slotReadinessWait)
		}
	})

	t.Run("real-sync-not-waited", func(t *testing.T) {
		bp, set := r118SlotWaitFixture(t, tip)
		set(true, tip+slotReadinessMaxGap+10, true)
		start := time.Now()
		if bp.waitForSlotReadiness(100) {
			t.Fatalf("expected real sync to skip the slot")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("real-sync path took %v, expected immediate refusal", d)
		}
	})
}

// TestR118_SyncerClearsTransientSyncOnCatchUp pins the R118-SYNC-CLEAR rule:
// the syncing flags raised by an incoming-block announcement are dropped the
// moment the local head reaches highestKnown (not up to 5s later on the next
// checkSync tick), while a real gap, a snap sync, or peers with no known
// height keep them set.
func TestR118_SyncerClearsTransientSyncOnCatchUp(t *testing.T) {
	t.Run("helper-guards", func(t *testing.T) {
		s := &Syncer{}
		s.highestKnown, s.currentHeight, s.syncing = 10, 9, true
		atomic.StoreInt32(&s.syncActive, 1)
		s.clearSyncFlagIfCaughtUpLocked()
		if !s.syncing || atomic.LoadInt32(&s.syncActive) != 1 {
			t.Fatalf("open gap: sync flags must stay set")
		}
		s.currentHeight = 10
		s.snapSyncing = true
		s.clearSyncFlagIfCaughtUpLocked()
		if !s.syncing || atomic.LoadInt32(&s.syncActive) != 1 {
			t.Fatalf("snap sync in progress: sync flags must stay set")
		}
		s.snapSyncing = false
		s.highestKnown = 0
		s.clearSyncFlagIfCaughtUpLocked()
		if !s.syncing || atomic.LoadInt32(&s.syncActive) != 1 {
			t.Fatalf("no known peer height: sync flags must stay set")
		}
		s.highestKnown = 10
		s.clearSyncFlagIfCaughtUpLocked()
		if s.syncing || atomic.LoadInt32(&s.syncActive) != 0 {
			t.Fatalf("caught up: sync flags must clear")
		}
	})

	t.Run("process-block-fast-path", func(t *testing.T) {
		bs := block.NewBlockStore(db.NewMemDB())
		r118PutChain(t, bs, 5, func(h uint64) uint64 { return h }, nil)
		s := NewSyncer(nil, bs, nil, nil, 1668)
		atomic.StoreInt32(&s.syncActive, 1)
		s.mu.Lock()
		s.syncing = true
		s.peerStatusReceived = true
		s.highestKnown = 5
		s.currentHeight = 4
		s.mu.Unlock()
		if !s.IsSyncing() {
			t.Fatalf("precondition: syncer should report syncing before catch-up")
		}
		blk := &encoding.Block{Header: &encoding.BlockHeader{Height: 5, Slot: 5}}
		if err := s.ProcessBlock(blk); err != nil {
			t.Fatalf("ProcessBlock: %v", err)
		}
		if s.IsSyncing() {
			t.Fatalf("after importing the missing block the transient sync flag must clear immediately")
		}
		if got := s.CurrentHeight(); got != 5 {
			t.Fatalf("currentHeight=%d want 5", got)
		}
	})
}

// TestR118_CensusBoundaryRunsWithoutLastSlotBlock pins R118-CENSUS-BOUNDARY:
// at the first tick of a new epoch the producer runs the previous epoch's
// boundary processing even when the attest path never ran (the epoch's last
// slot had no block), so the boundary block embeds a census instead of the
// empty frame; and each epoch is processed at most once across both triggers.
func TestR118_CensusBoundaryRunsWithoutLastSlotBlock(t *testing.T) {
	vals := []*consensus.Validator{
		{Address: types.Address{1}, Stake: big.NewInt(1000), Active: true},
		{Address: types.Address{2}, Stake: big.NewInt(1000), Active: true},
	}
	vs, err := consensus.NewValidatorSet(vals)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q, err := consensus.NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	bp := &BlockProducer{qpos: q, node: &Node{config: &Config{Name: "r118-test"}}}

	// Non-boundary slot: the trigger is a no-op.
	bp.ensureEpochBoundaryProcessed(33)
	if len(bp.epochBoundaryDone) != 0 {
		t.Fatalf("non-boundary slot triggered boundary processing: %v", bp.epochBoundaryDone)
	}

	// First slot of epoch 1 (slot 32) runs the epoch-0 boundary even though no
	// attestation path ran for slot 31.
	bp.ensureEpochBoundaryProcessed(32)
	if !bp.epochBoundaryDone[0] {
		t.Fatalf("epoch 0 boundary was not processed at the epoch-1 boundary tick")
	}

	// A late attest-path trigger for the same epoch is a no-op.
	if bp.claimEpochBoundary(0) {
		t.Fatalf("epoch 0 claimed a second time")
	}

	// The next epoch boundary processes epoch 1.
	bp.ensureEpochBoundaryProcessed(64)
	if !bp.epochBoundaryDone[1] {
		t.Fatalf("epoch 1 boundary was not processed at the epoch-2 boundary tick")
	}
	if !bp.epochBoundaryDone[0] || !bp.epochBoundaryDone[1] {
		t.Fatalf("unexpected boundary-done set: %v", bp.epochBoundaryDone)
	}
}
