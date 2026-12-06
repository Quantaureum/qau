// Quantaureum Node source, version 1.0.0.
// Package node — R97c-UNVALIDATED-DRAIN regression tests (2026-12-06).
//
// R97b-UNVALIDATED-DRAIN (2026-08-30) drains unvalidated-block markers only
// on the MATCH path of rebuildRange's final state-root verification. Three
// supply-side leaks remained, each driving the fail-closed
// maxUnvalidatedBlocks (IN-08) cap toward a sync freeze (first detonated on
// a production RPC follower, 2026-12-06):
//
//  1. R63-STATE-ROOT-TRUST path: on a final-verification MISMATCH the R63
//     branch marks the range verified (stateVerifiedHeight = toHeight) and
//     returns BEFORE the R97b drain — every marker at or below toHeight
//     (notably stranded ones below fromHeight, which no future rebuild can
//     reach) survives, so each mismatch rebuild leaks toward the cap, and
//     once the cap froze currentHeight the rebuild triggers disarmed
//     permanently (startHeight == currentHeight, verified == current).
//  2. Full sync mode: ProcessBlock marks every sync-persisted block, but
//     the post-apply clear was gated on `!isSyncActive()` only. Full mode
//     re-executes every block (applyBlock runs), so its marker is stale the
//     moment apply succeeds — yet it was never cleared. A full replay of a
//     chain longer than 100000 blocks (genesis / low-checkpoint resync)
//     accumulated markers until IN-08 aborted sync mid-replay.
//  3. Cap abort: reaching the IN-08 cap refused the block without first
//     draining markers at or below stateVerifiedHeight, which a verified
//     cumulative root has already proven.
//
// These tests pin the fixes: R63 drains, full mode clears, cap abort
// drains-then-rechecks. The IN-08 fail-closed semantics themselves (cap
// value, abort on a still-full map) are unchanged.
package node

import (
	"encoding/binary"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// TestR97c_R63TrustPathDrainsMarkersAtOrBelowVerifiedHeight pins fix 1.
//
// A canonical 5-block chain is stored with deliberately wrong header
// StateRoots: rebuildRange applies each block with
// skipStateRootValidation=true (per-block mismatch is tolerated while
// stateRootEnforcementHeight is 0), then the FINAL verification against the
// tip header mismatches, which routes into the R63-STATE-ROOT-TRUST branch.
//
// The marker inventory mirrors what a catch-up sync leaves behind: in-range
// markers (cleared per-block by the rebuild loop regardless), a STRANDED
// marker below the range (the leak — no future rebuild can ever reach it),
// and an ahead marker above the range (benign, must survive).
//
// Fails without the fix: R63 returns true before the R97b drain, so the
// stranded marker survives a rebuild that just declared the whole range
// verified — the R63 trust decision and the fail-closed surface disagree,
// and the survivor leaks toward the IN-08 cap across every mismatch rebuild.
func TestR97c_R63TrustPathDrainsMarkersAtOrBelowVerifiedHeight(t *testing.T) {
	s, bs, _ := r38p1_08_newSyncerWithStore(t)
	genesisHeader := r38p1_08_seedGenesis(t, s, bs)

	const rangeEnd = uint64(5)
	parent := genesisHeader
	var inRangeHashes []types.Hash
	for h := uint64(1); h <= rangeEnd; h++ {
		header := r38p1_08_makeValidChildHeader(parent)
		header.Signature = make([]byte, 3293)
		header.StateRoot = types.Hash{0xAA} // deliberately wrong → final mismatch
		header.ReceiptRoot = types.Hash{0xBB}
		blk := &encoding.Block{Header: header, Transactions: nil}
		if err := bs.PutBlockWithIndex(blk); err != nil {
			t.Fatalf("PutBlockWithIndex(%d): %v", h, err)
		}
		inRangeHashes = append(inRangeHashes, block.ComputeBlockHash(header))
		parent = header
	}

	// Seed the marker inventory in memory AND in the durable store, the way
	// the sync path left it before the rebuild ran.
	strandedHash := types.Hash{0xFE} // height 0 — below the range, unreachable
	aheadHash := types.Hash{0xFF}    // height 6 — above the range, benign
	s.mu.Lock()
	for i, h := range inRangeHashes {
		s.unvalidatedBlocks[h] = uint64(i + 1)
	}
	s.unvalidatedBlocks[strandedHash] = 0
	s.unvalidatedBlocks[aheadHash] = rangeEnd + 1
	s.mu.Unlock()
	seedMarkers := []block.UnvalidatedMarker{{Hash: strandedHash, Height: 0}}
	for i, h := range inRangeHashes {
		seedMarkers = append(seedMarkers, block.UnvalidatedMarker{Hash: h, Height: uint64(i + 1)})
	}
	seedMarkers = append(seedMarkers, block.UnvalidatedMarker{Hash: aheadHash, Height: rangeEnd + 1})
	if err := bs.MarkBlocksUnvalidatedBatch(seedMarkers); err != nil {
		t.Fatalf("MarkBlocksUnvalidatedBatch: %v", err)
	}

	// Preconditions: the inventory is really there, in both surfaces.
	if !s.IsCanonicalUnvalidated(strandedHash) {
		t.Fatal("precondition: stranded marker must be present before the rebuild")
	}
	if durable, err := bs.LoadUnvalidatedMarkers(); err != nil || len(durable) != len(seedMarkers) {
		t.Fatalf("precondition: durable markers = %d (err=%v), want %d", len(durable), err, len(seedMarkers))
	}

	got := s.rebuildRange(1, rangeEnd)
	if !got {
		t.Fatal("rebuildRange must return true via the R63-STATE-ROOT-TRUST path " +
			"(final root mismatch on a trusted base); the fixture did not reach R63")
	}
	s.mu.RLock()
	verified := s.stateVerifiedHeight
	s.mu.RUnlock()
	if verified != rangeEnd {
		t.Fatalf("stateVerifiedHeight = %d, want %d — R63 did not mark the range verified", verified, rangeEnd)
	}

	// FIX 1 assertion: R63 declared the canonical chain through rangeEnd
	// authoritative, so every marker at or below rangeEnd is stale — the
	// same cumulative-root reasoning R97b applies on the match path.
	if s.IsCanonicalUnvalidated(strandedHash) {
		t.Errorf("stranded marker (height 0) survived the R63 trust path — this is the " +
			"R97c leak: R63 marked the range verified and returned before the R97b drain, " +
			"and no future rebuild can ever reach a marker below fromHeight")
	}
	if durable, err := bs.LoadUnvalidatedMarkers(); err != nil {
		t.Fatalf("LoadUnvalidatedMarkers: %v", err)
	} else if _, ok := durable[strandedHash]; ok {
		t.Errorf("durable stranded marker (height 0) survived the R63 trust path — a restart " +
			"would resurrect the leak against the IN-08 cap")
	}

	// Markers above the verified height must survive on BOTH paths: nothing
	// has proven them, and clearing them would turn fail-closed into a
	// false all-clear.
	if !s.IsCanonicalUnvalidated(aheadHash) {
		t.Errorf("ahead marker (height %d) was drained — markers above the verified height "+
			"must be preserved", rangeEnd+1)
	}
	if durable, err := bs.LoadUnvalidatedMarkers(); err != nil {
		t.Fatalf("LoadUnvalidatedMarkers: %v", err)
	} else if _, ok := durable[aheadHash]; !ok {
		t.Errorf("durable ahead marker (height %d) was cleared — markers above the verified "+
			"height must be preserved", rangeEnd+1)
	}
}

// TestR97c_FullSyncModeApplyClearsMarker pins fix 2.
//
// With syncActive=1 AND fullSyncMode=1, ProcessBlock marks the block
// unvalidated on the sync path, then (unlike plain sync mode) RUNS
// applyBlock. When apply succeeds — the header carries the true
// post-execution state root, as a genuine full-mode replay of canonical
// blocks does — the marker is stale and must be cleared, exactly as the
// non-sync path clears it.
//
// Fails without the fix: the clear is gated on `!isSyncActive()` only, so a
// full-mode replay accumulates one marker per block until the fail-closed
// IN-08 cap aborts sync mid-replay (a genesis/low-checkpoint full resync of
// a chain longer than maxUnvalidatedBlocks can never complete).
func TestR97c_FullSyncModeApplyClearsMarker(t *testing.T) {
	s, bs, _ := r38p1_08_newSyncerWithStore(t)
	genesisHeader := r38p1_08_seedGenesis(t, s, bs)

	// Compute the real post-apply root for an empty height-1 block: with no
	// QPOS linked, applyEpochRewards is a no-op, so the transition is exactly
	// CommitWithBlock(1) — deterministic given the same starting state. A
	// completely fresh state commits the ZERO root, which ProcessBlock's
	// zero-StateRoot gate rejects, so seed one identical account into BOTH
	// the probe and the harness stateDB: the header then carries a non-zero
	// root that strict applyBlock reproduces, exactly like a genuine
	// full-mode replay of canonical blocks.
	seedAddr := types.BytesToAddress([]byte{0x42})
	seedAmount := big.NewInt(1000)
	s.stateDB.SetBalance(seedAddr, seedAmount)
	probe := state.NewStateDB()
	probe.SetBalance(seedAddr, seedAmount)
	release := probe.BeginExecution()
	realRoot, err := probe.CommitWithBlock(1)
	release()
	if err != nil {
		t.Fatalf("probe CommitWithBlock: %v", err)
	}
	if realRoot == (types.Hash{}) {
		t.Fatal("probe committed a zero state root — fixture cannot exercise the strict apply path")
	}

	atomic.StoreInt32(&s.syncActive, 1)
	s.SetFullSyncMode(true)

	child := r38p1_08_makeValidChildHeader(genesisHeader)
	child.Signature = make([]byte, 3293)
	child.StateRoot = realRoot
	child.ReceiptRoot = types.Hash{0xBB}
	blk := &encoding.Block{Header: child, Transactions: nil}
	blkHash := block.ComputeBlockHash(child)

	if err := s.ProcessBlock(blk); err != nil {
		t.Fatalf("ProcessBlock in full sync mode must succeed for an empty block whose "+
			"header carries the true post-execution root: %v", err)
	}
	// The block must be canonical — the marker question is only meaningful
	// for a block that actually landed in the store.
	if exists, _ := bs.HasBlock(blkHash); !exists {
		t.Fatal("precondition: block must be in the canonical store after ProcessBlock")
	}

	// FIX 2 assertion: full mode re-executed the block, so the marker the
	// sync path wrote for it is stale and must be gone from both surfaces.
	if s.IsCanonicalUnvalidated(blkHash) {
		t.Errorf("full-mode re-executed block is still marked unvalidated — the clear gate "+
			"must fire whenever applyBlock actually ran (full mode), or a full replay longer "+
			"than %d blocks aborts on the IN-08 cap mid-replay", maxUnvalidatedBlocks)
	}
	if durable, err := bs.LoadUnvalidatedMarkers(); err != nil {
		t.Fatalf("LoadUnvalidatedMarkers: %v", err)
	} else if _, ok := durable[blkHash]; ok {
		t.Errorf("durable marker for the full-mode re-executed block survived — a restart " +
			"would resurrect it against the IN-08 cap")
	}
}

// TestR97c_CapAbortDrainsVerifiedMarkersFirst pins fix 3.
//
// The IN-08 cap check runs after PutBlockWithIndex; when the map is full the
// block is refused and sync aborts. Before refusing, markers at or below
// stateVerifiedHeight have already been proven by a verified cumulative
// state root (the R97b reasoning), so draining them first cannot widen the
// fail-closed surface — and it downgrades "freeze mid-catch-up" into
// "self-heal and continue" whenever proven markers occupy capacity.
//
// The test fills the map to exactly the cap: 10 markers below the verified
// height (proven) and the rest above it (unproven). Fails without the fix:
// ProcessBlock returns the IN-08 abort error even though 10 provably-stale
// markers were holding capacity.
func TestR97c_CapAbortDrainsVerifiedMarkersFirst(t *testing.T) {
	s, bs, _ := r38p1_08_newSyncerWithStore(t)
	genesisHeader := r38p1_08_seedGenesis(t, s, bs)
	atomic.StoreInt32(&s.syncActive, 1)

	const provenCount = 10
	const verifiedHeight = uint64(50)
	s.mu.Lock()
	s.stateVerifiedHeight = verifiedHeight
	for i := 0; i < provenCount; i++ {
		var h types.Hash
		binary.BigEndian.PutUint64(h[0:8], uint64(i+1))
		s.unvalidatedBlocks[h] = verifiedHeight - 10 + uint64(i) // heights 40..49: proven
	}
	for i := 0; i < maxUnvalidatedBlocks-provenCount; i++ {
		var h types.Hash
		binary.BigEndian.PutUint64(h[0:8], uint64(1_000_000+i))
		s.unvalidatedBlocks[h] = verifiedHeight + 1 + uint64(i) // above verified: unproven
	}
	inventory := len(s.unvalidatedBlocks)
	s.mu.Unlock()
	if inventory != maxUnvalidatedBlocks {
		t.Fatalf("precondition: marker inventory = %d, want exactly %d", inventory, maxUnvalidatedBlocks)
	}

	child := r38p1_08_makeValidChildHeader(genesisHeader)
	child.Signature = make([]byte, 3293)
	child.StateRoot = types.Hash{0xAA}
	child.ReceiptRoot = types.Hash{0xBB}
	blk := &encoding.Block{Header: child, Transactions: nil}
	blkHash := block.ComputeBlockHash(child)

	// Plain sync mode (full mode off): applyBlock is skipped, so the marker
	// written for this block legitimately persists — the ONLY way ProcessBlock
	// can accept it is by draining the proven markers first.
	if err := s.ProcessBlock(blk); err != nil {
		t.Fatalf("ProcessBlock must survive a full marker map by draining proven markers "+
			"before the IN-08 abort (fail-closed semantics otherwise unchanged): %v", err)
	}

	s.mu.RLock()
	_, inserted := s.unvalidatedBlocks[blkHash]
	total := len(s.unvalidatedBlocks)
	s.mu.RUnlock()
	if !inserted {
		t.Fatal("the new block's marker was not inserted after the pre-abort drain")
	}
	if total != maxUnvalidatedBlocks-provenCount+1 {
		t.Errorf("marker inventory after drain+insert = %d, want %d "+
			"(%d proven markers drained, 1 inserted)", total, maxUnvalidatedBlocks-provenCount+1, provenCount)
	}
	// The drain must not touch unproven markers above the verified height.
	if s.UnvalidatedBlockCount() < maxUnvalidatedBlocks-provenCount {
		t.Errorf("unproven markers above the verified height were drained — only markers "+
			"at or below stateVerifiedHeight (%d) may be dropped", verifiedHeight)
	}
}
