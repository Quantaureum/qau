// Quantaureum Node source, version 1.0.0.
// Package node — regression tests for the R62×R38 snap-pivot reconciliation
// defect: a completed snap sync installs the state at the pivot height while
// the block-store tip lags far below (sync mode deliberately does not advance
// latestBlockKey). The R38 stale-head correction then read that gap as
// corruption and rewound the head onto the pivot-era state, after which every
// historical replay failed nonce validation and the node wedged permanently.
//
// The fix carries a durable snap pivot marker (height + verified state root)
// and the reconciliation invariant: once the state has verifiably covered
// height H, the chain head must never rewind below H — at Start(), in the R38
// reset, and in the continuous-tip reset. The tests here pin the marker write,
// the floor sites, the restart resume, the fail-closed paths, and the
// pivot-install retry budget.
package node

import (
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// pivotMarker_incidentShape bundles the pieces the reconciliation tests share:
// one MemDB behind both the block store and the state DB (mirroring the node
// layout where the two BoltDB files live under one data directory), in sync
// mode so latestBlockKey never advances (the fresh-node shape).
type pivotMarker_incidentShape struct {
	s   *Syncer
	bs  *block.BlockStore
	sdb *state.StateDB
	raw db.Database
}

func pivotMarker_newIncidentShape(t *testing.T) *pivotMarker_incidentShape {
	t.Helper()
	raw := db.NewMemDB()
	bs := block.NewBlockStore(raw)
	// Sync mode ON before any block lands: every PutBlock leaves
	// latestBlockKey untouched, exactly like a fresh syncing node.
	bs.SetSyncMode(true)
	sdb := state.NewStateDB(raw)
	s := NewSyncer(nil, bs, sdb, nil, 1333)
	return &pivotMarker_incidentShape{s: s, bs: bs, sdb: sdb, raw: raw}
}

// pivotMarker_testAccount returns a fixed snap-era account and its encoding.
func pivotMarker_testAccount(t *testing.T) (types.Address, []byte) {
	t.Helper()
	acc := &state.Account{Nonce: 51, Balance: new(big.Int).SetUint64(7)}
	return types.BytesToAddress([]byte{0x51}), acc.Encode()
}

// pivotMarker_verifiedRoot computes the state root a rebuild of the given
// account set produces, so a test pivot header can carry a StateRoot the
// durable state can actually reproduce (the production analog is the pivot
// block's canonical header root, verified by the producer's commit path).
func pivotMarker_verifiedRoot(t *testing.T, addr types.Address, data []byte) types.Hash {
	t.Helper()
	probe := state.NewStateDB(db.NewMemDB())
	if err := probe.ImportAccount(addr, data); err != nil {
		t.Fatalf("probe ImportAccount: %v", err)
	}
	root, err := probe.RebuildTrieFromAccounts()
	if err != nil {
		t.Fatalf("probe RebuildTrieFromAccounts: %v", err)
	}
	return root
}

// pivotMarker_chainWithRoot seeds genesis + count blocks (same header
// construction as snapDefect_chainWithTx) but carries the rebuild-verified
// state root in every header, so the stored pivot's hash matches the header
// the snap session will install (the production analog: the pivot block's
// canonical header root is the root the imported state reproduces).
func pivotMarker_chainWithRoot(t *testing.T, p *pivotMarker_incidentShape, count int, root types.Hash) []*encoding.Block {
	t.Helper()
	parent := r38p1_08_seedGenesis(t, p.s, p.bs)
	blocks := make([]*encoding.Block, 0, count)
	prev := parent
	for i := 1; i <= count; i++ {
		hdr := r38p1_08_makeValidChildHeader(prev)
		hdr.Signature = make([]byte, 3293)
		hdr.StateRoot = root
		hdr.ReceiptRoot = types.Hash{0xBB}
		blk := &encoding.Block{Header: hdr, Transactions: nil}
		if err := p.bs.PutBlock(blk); err != nil {
			t.Fatalf("seed block %d: PutBlock failed: %v", i, err)
		}
		blocks = append(blocks, blk)
		prev = hdr
	}
	return blocks
}

// pivotMarker_pivotHeader builds a header-only pivot carrier far above the
// contiguous store tip (the snap-shape gap: block bodies lag, the pivot is
// installed as a header-only anchor at network-height-128).
func pivotMarker_pivotHeader(t *testing.T, p *pivotMarker_incidentShape, parent *encoding.BlockHeader, root types.Hash) *encoding.BlockHeader {
	t.Helper()
	hdr := r38p1_08_makeValidChildHeader(parent)
	hdr.Height = 10
	hdr.Signature = make([]byte, 3293)
	hdr.StateRoot = root
	hdr.ReceiptRoot = types.Hash{0xBB}
	return hdr
}

// stageSnapSession stages a snap session at the given pivot the way the
// production session ends: the account set is buffered, the pivot header
// (with the verifiable state root) is known, and a validator is present so
// state-root verification runs instead of failing closed.
func (p *pivotMarker_incidentShape) stageSnapSession(t *testing.T, pivotHeight uint64, pivotHeader *encoding.BlockHeader) {
	t.Helper()
	addr, accData := pivotMarker_testAccount(t)
	p.s.mu.Lock()
	p.s.blockValidator = core.NewBlockValidator(1333, 30000000)
	p.s.snapSyncing = true
	p.s.snapTargetBlock = pivotHeight
	p.s.snapTargetHeader = pivotHeader
	p.s.currentHeight = 0
	p.s.snapAccounts = map[types.Address][]byte{addr: accData}
	p.s.mu.Unlock()
	p.s.completeSnapSync()
}

func TestSnapPivotMarker_R62SuccessPersistsMarker(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)
	pivotHeader := pivotMarker_pivotHeader(t, p, blocks[1].Header, root)

	p.stageSnapSession(t, 10, pivotHeader)

	p.s.mu.RLock()
	advanced := p.s.currentHeight
	verified := p.s.stateVerifiedHeight
	p.s.mu.RUnlock()
	if advanced != 10 {
		t.Fatalf("currentHeight = %d, want 10 (snap advance)", advanced)
	}
	if verified != 10 {
		t.Fatalf("stateVerifiedHeight = %d, want 10 (set by snap completion)", verified)
	}

	markerH, markerRoot, ok := p.bs.SnapPivotMarker()
	if !ok {
		t.Fatal("snap pivot marker missing after a successful R62 advance")
	}
	if markerH != 10 {
		t.Fatalf("marker height = %d, want 10", markerH)
	}
	if markerRoot != blocks[1].Header.StateRoot {
		t.Fatalf("marker root = %x, want the verified pivot header root %x", markerRoot, blocks[1].Header.StateRoot)
	}
}

// TestSnapPivotMarker_CheckSyncDoesNotRewindHeadBelowPivot is the main
// regression: with the state imported at the pivot and the store tip still at
// genesis (sync mode), a checkSync tick must not rewind the head to the
// store tip. Before the fix, R38 reset currentHeight 2 → 0 and the node
// replayed history against pivot-era state until a nonce gate wedged it.
func TestSnapPivotMarker_CheckSyncDoesNotRewindHeadBelowPivot(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)
	pivotHeader := pivotMarker_pivotHeader(t, p, blocks[1].Header, root)

	p.stageSnapSession(t, 10, pivotHeader)

	p.s.mu.RLock()
	before := p.s.currentHeight
	p.s.mu.RUnlock()
	if before != 10 {
		t.Fatalf("precondition: currentHeight = %d, want 10 (snap advance)", before)
	}
	if storeH, err := p.bs.GetLatestHeight(); err != nil || storeH != 2 {
		t.Fatalf("precondition: storeHeight = %d (err=%v), want 2 — the store tip must lag the pivot (sync mode must keep latestBlockKey below the header-only pivot)", storeH, err)
	}

	p.s.checkSync()

	p.s.mu.RLock()
	after := p.s.currentHeight
	verified := p.s.stateVerifiedHeight
	p.s.mu.RUnlock()
	if after != 10 {
		t.Fatalf("currentHeight = %d after checkSync, want 10 — the R38 reset must be clamped to the verified-state floor, not rewound to the store tip", after)
	}
	if verified != 10 {
		t.Fatalf("stateVerifiedHeight = %d after checkSync, want 10", verified)
	}
}

// TestSnapPivotMarker_StartResumesAlongMarker pins the restart variant: a new
// Syncer over the same databases must lift the head from the store tip (0)
// to the pivot height when the durable state verifies against the marker.
func TestSnapPivotMarker_StartResumesAlongMarker(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)
	pivotHeader := pivotMarker_pivotHeader(t, p, blocks[1].Header, root)

	p.stageSnapSession(t, 10, pivotHeader)

	// "Restart": a fresh StateDB over the same durable keys (raw snap keys,
	// no trie) and a fresh Syncer. The raw-imported state has no trie, so
	// the restart path must rebuild it from the account keys to verify.
	restartedSDB := state.NewStateDB(p.raw)
	restarted := NewSyncer(nil, p.bs, restartedSDB, nil, 1333)
	if err := restarted.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = restarted.Stop() }()

	restarted.mu.RLock()
	after := restarted.currentHeight
	verified := restarted.stateVerifiedHeight
	snapStill := restarted.IsSnapSyncing()
	restarted.mu.RUnlock()
	if after != 10 {
		t.Fatalf("currentHeight after restart = %d, want 10 (resume along the pivot marker, not the store tip)", after)
	}
	if verified != 10 {
		t.Fatalf("stateVerifiedHeight after restart = %d, want 10", verified)
	}
	if snapStill {
		t.Fatal("snap must not re-trigger on the restarted node")
	}
	if h, err := p.bs.GetLatestHeight(); err != nil || h != 10 {
		t.Fatalf("latestBlockKey was not re-anchored at the pivot: height=%d err=%v, want 10", h, err)
	}
}

// TestSnapPivotMarker_StartVerificationFailureFailsClosed pins the fail-closed
// side of the startup reconciliation: a marker whose root the durable state
// cannot reproduce must be cleared, must not lift the head, and must force
// full sync.
func TestSnapPivotMarker_StartVerificationFailureFailsClosed(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)

	p.stageSnapSession(t, 2, blocks[1].Header)

	// Corrupt the provenance: the marker now claims a root the state cannot
	// reproduce (tampered state dir / partial loss).
	if err := p.bs.PutSnapPivotMarker(2, types.Hash{0xDE, 0xAD}); err != nil {
		t.Fatalf("PutSnapPivotMarker: %v", err)
	}

	restarted := NewSyncer(nil, p.bs, state.NewStateDB(p.raw), nil, 1333)
	restarted.mu.Lock()
	restarted.currentHeight = 0
	restarted.reconcileSnapPivotMarkerLocked()
	restarted.mu.Unlock()

	if _, _, ok := p.bs.SnapPivotMarker(); ok {
		t.Fatal("the unverifiable marker must be cleared (fail-closed)")
	}
	if atomic.LoadInt32(&restarted.fullSyncMode) != 1 {
		t.Fatal("full sync mode must be forced when the marker does not verify")
	}
	restarted.mu.RLock()
	after := restarted.currentHeight
	restarted.mu.RUnlock()
	if after == 2 {
		t.Fatal("the head must not be lifted along an unverifiable marker")
	}
}

// TestSnapPivotMarker_StartFailsClosedWhenPivotBlockMissing pins the store
// tamper corner: a verified state and marker are worthless without the pivot
// block anchoring the chain — the head cannot continue from pivot+1 without
// it, so the marker must be cleared and full sync forced.
func TestSnapPivotMarker_StartFailsClosedWhenPivotBlockMissing(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)
	pivotHeader := pivotMarker_pivotHeader(t, p, blocks[1].Header, root)

	p.stageSnapSession(t, 10, pivotHeader)

	if _, err := p.bs.DeleteBlocksFromHeight(1); err != nil {
		t.Fatalf("DeleteBlocksFromHeight: %v", err)
	}
	// the header-only pivot above the contiguous tip is not reached by the
	// contiguous deletion walk — drop it explicitly.
	if err := p.bs.DeleteBlockAtHeight(10); err != nil {
		t.Fatalf("DeleteBlockAtHeight(10): %v", err)
	}

	restarted := NewSyncer(nil, p.bs, state.NewStateDB(p.raw), nil, 1333)
	restarted.mu.Lock()
	restarted.currentHeight = 0
	restarted.reconcileSnapPivotMarkerLocked()
	restarted.mu.Unlock()

	if _, _, ok := p.bs.SnapPivotMarker(); ok {
		t.Fatal("the marker must be cleared when the pivot block is missing")
	}
	if atomic.LoadInt32(&restarted.fullSyncMode) != 1 {
		t.Fatal("full sync mode must be forced when the pivot block is missing")
	}
	restarted.mu.RLock()
	after := restarted.currentHeight
	restarted.mu.RUnlock()
	if after == 2 {
		t.Fatal("the head must not be lifted when the pivot block is missing")
	}
}

// TestSnapPivotMarker_FloorEvidenceTiers pins snapStateFloorLocked directly:
//   - the in-process verified height (stateVerifiedHeight) applies alone;
//   - the durable marker applies when the committed height reached the pivot;
//   - without evidence the floor stays at the in-process claim (a state that
//     cannot verify against the marker must not extend it).
func TestSnapPivotMarker_FloorEvidenceTiers(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)
	pivotHeader := pivotMarker_pivotHeader(t, p, blocks[1].Header, root)

	p.stageSnapSession(t, 10, pivotHeader)

	// Tier 1: in-process verified height.
	p.s.mu.RLock()
	floor := p.s.snapStateFloorLocked()
	p.s.mu.RUnlock()
	if floor != 10 {
		t.Fatalf("floor = %d, want 10 (in-process stateVerifiedHeight)", floor)
	}

	// Tier 2: durable committed height — a restarted process whose durable
	// anchor is at the pivot (blocks were applied and committed past it).
	lchSDB := state.NewStateDB(db.NewMemDB())
	if err := lchSDB.ImportAccount(addr, accData); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}
	if _, err := lchSDB.CommitWithBlock(10); err != nil {
		t.Fatalf("CommitWithBlock(10): %v", err)
	}
	lchSyncer := NewSyncer(nil, p.bs, lchSDB, nil, 1333)
	lchSyncer.mu.RLock()
	floor2 := lchSyncer.snapStateFloorLocked()
	lchSyncer.mu.RUnlock()
	if floor2 != 10 {
		t.Fatalf("floor = %d, want 10 (durable marker + committed height)", floor2)
	}

	// No evidence: an unrelated empty state must not extend the floor past
	// the in-process claim (here zero on a fresh syncer).
	emptySyncer := NewSyncer(nil, p.bs, state.NewStateDB(db.NewMemDB()), nil, 1333)
	emptySyncer.mu.RLock()
	floor3 := emptySyncer.snapStateFloorLocked()
	emptySyncer.mu.RUnlock()
	if floor3 != 0 {
		t.Fatalf("floor = %d, want 0 — a state that cannot verify against the marker must not extend the floor", floor3)
	}
}

// TestSnapPivotMarker_PivotInstallFailureFailsClosed pins the bounded-retry +
// fail-closed behavior of the R62 install: a persistently failing install
// (here: a conflicting canonical block at the pivot height, which PutBlock
// refuses to overwrite) turns the session into a full-sync fallback with the
// imported state discarded, instead of leaving the state-ahead/head-behind
// middle state.
func TestSnapPivotMarker_PivotInstallFailureFailsClosed(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)

	// A DIFFERENT header at the pivot height: HasBlock(its hash) is false, so
	// the install path runs — and PutBlock refuses it as a fork conflict for
	// every retry attempt.
	conflictingHeader := r38p1_08_makeValidChildHeader(blocks[0].Header)
	conflictingHeader.Signature = make([]byte, 3293)
	conflictingHeader.StateRoot = root
	conflictingHeader.ReceiptRoot = types.Hash{0xDD}
	if block.ComputeBlockHash(conflictingHeader) == block.ComputeBlockHash(blocks[1].Header) {
		t.Fatal("precondition: the conflicting header must hash differently from the stored pivot")
	}

	p.s.mu.Lock()
	p.s.blockValidator = core.NewBlockValidator(1333, 30000000)
	p.s.snapSyncing = true
	p.s.snapTargetBlock = 2
	p.s.snapTargetHeader = conflictingHeader
	p.s.currentHeight = 0
	p.s.snapAccounts = map[types.Address][]byte{addr: accData}
	p.s.mu.Unlock()
	p.s.completeSnapSync()

	p.s.mu.RLock()
	completed := p.s.snapSyncCompleted
	advanced := p.s.currentHeight
	p.s.mu.RUnlock()
	if completed {
		t.Fatal("a session whose pivot install failed must not complete successfully")
	}
	if atomic.LoadInt32(&p.s.fullSyncMode) != 1 {
		t.Fatal("full sync mode must be forced after the pivot install fails")
	}
	if _, _, ok := p.bs.SnapPivotMarker(); ok {
		t.Fatal("no pivot marker may be written for a failed install")
	}
	if advanced == 2 {
		t.Fatal("the head must not be advanced when the pivot install failed")
	}
}
