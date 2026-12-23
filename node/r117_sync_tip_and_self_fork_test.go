// Quantaureum Node source, version 1.0.0.
// Package node — regression tests for R117: two production defect classes
// observed on mainnet, both fixed here.
//
//  1. R117-SYNC-TIP-FASTPATH: checkSync's "storeHeight < currentHeight" branch
//     called Syncer.findContinuousTip, which walked the store one
//     GetBlockByHeight per height from 1 while holding s.mu. A benign
//     produce/PutBlock race (currentHeight advanced one tick before the latest
//     pointer moved) parked the syncer lock for minutes on a 544k-block store
//     and froze the node for minutes (stalled across several slots).
//     Fix: use the block store's single-transaction FindContinuousTip and
//     re-anchor the lagging latest pointer.
//
//  2. R117-SELF-FORK-HEAL: a block produced by this node's own validator that
//     conflicts with a validly signed peer block wedged the node forever —
//     every peer gossips the SAME canonical child block, so the per-fork
//     unique-block counter (forkSeenBlocks) stayed at 1 and the peerCount
//     threshold was never reached (the node stayed wedged across slots).
//     Fix: when the conflicting local block was produced by this node's own
//     validator and the competing block is validly signed, accept the peer
//     chain and roll back.
package node

import (
	"os"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/types"
)

func r117_testProposerAddr() types.Address {
	b := make([]byte, 20)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return types.BytesToAddress(b)
}

func r117_seedChain(t *testing.T, count int) (*pivotMarker_incidentShape, types.Hash, []*encoding.Block) {
	t.Helper()
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, count, root)
	p.bs.SetSyncMode(false)
	return p, root, blocks
}

// TestR117_CheckSyncUsesFastContinuityScan pins that checkSync no longer uses
// the O(currentHeight) per-height walk under s.mu (source-level assertion: the
// slow helper is deleted and checkSync calls the block store's fast scan).
func TestR117_CheckSyncUsesFastContinuityScan(t *testing.T) {
	src, err := os.ReadFile("syncer.go")
	if err != nil {
		t.Fatalf("read syncer.go: %v", err)
	}
	body := string(src)
	if strings.Contains(body, "s.findContinuousTip()") {
		t.Fatal("checkSync must not call the per-height Syncer.findContinuousTip walk (R117-SYNC-TIP-FASTPATH)")
	}
	if strings.Contains(body, "func (s *Syncer) findContinuousTip()") {
		t.Fatal("the O(n) per-height Syncer.findContinuousTip helper must be removed (R117-SYNC-TIP-FASTPATH)")
	}
	if !strings.Contains(body, "continuousTip := s.blockStore.FindContinuousTip()") {
		t.Fatal("checkSync must use blockStore.FindContinuousTip (single-pass continuity scan)")
	}
}

// TestR117_CheckSyncReanchorsLaggingLatestPointer reproduces the benign
// produce/PutBlock race shape (blocks 1..6 stored, head at 6, latest pointer
// still at 5) and pins that a checkSync tick neither rewinds the head nor
// leaves the store tip lagging.
func TestR117_CheckSyncReanchorsLaggingLatestPointer(t *testing.T) {
	p, _, blocks := r117_seedChain(t, 6)
	p.bs.SetLatestBlock(blocks[4]) // height 5
	if h, err := p.bs.GetLatestHeight(); err != nil || h != 5 {
		t.Fatalf("precondition: storeHeight = %d (err=%v), want 5", h, err)
	}
	p.s.mu.Lock()
	p.s.currentHeight = 6
	p.s.stateVerifiedHeight = 6
	p.s.highestKnown = 6
	p.s.mu.Unlock()

	p.s.checkSync()

	p.s.mu.RLock()
	cur := p.s.currentHeight
	ver := p.s.stateVerifiedHeight
	p.s.mu.RUnlock()
	if cur != 6 {
		t.Fatalf("currentHeight = %d after checkSync, want 6 (head must not be rewound)", cur)
	}
	if ver != 6 {
		t.Fatalf("stateVerifiedHeight = %d after checkSync, want 6", ver)
	}
	if h, err := p.bs.GetLatestHeight(); err != nil || h != 6 {
		t.Fatalf("storeHeight = %d (err=%v) after checkSync, want 6 (latest pointer must be re-anchored)", h, err)
	}
}

// r117_altHeaderFor builds a validly-shaped competing child header that
// differs from the canonical one (different timestamp) so it hashes
// differently.
func r117_altHeaderFor(parent *encoding.BlockHeader, root types.Hash, tsDelta int64) *encoding.BlockHeader {
	hdr := r38p1_08_makeValidChildHeader(parent)
	hdr.Signature = make([]byte, 3293)
	hdr.StateRoot = root
	hdr.ReceiptRoot = types.Hash{0xBB}
	hdr.Timestamp += tsDelta
	return hdr
}

// TestR117_SelfForkAutoHealOnParentConflict pins the parent-conflict path: the
// node holds its OWN block at height 5 (produced by its own validator); a peer
// block at height 6 built on a different height-5 block arrives. Before R117
// the node logged match=false forever (attempt counter stuck at 1); now it
// accepts the peer chain and rolls back its own block.
func TestR117_SelfForkAutoHealOnParentConflict(t *testing.T) {
	p, root, blocks := r117_seedChain(t, 4)
	own := r117_testProposerAddr()
	p.s.SetValidatorAddress(own)

	// Our own produced block at height 5.
	ourHdr := r117_altHeaderFor(blocks[3].Header, root, 0)
	if ourHdr.ProposerAddr != own {
		t.Fatalf("fixture: proposer = %x, want %x", ourHdr.ProposerAddr, own)
	}
	our5 := &encoding.Block{Header: ourHdr}
	if err := p.bs.PutBlock(our5); err != nil {
		t.Fatalf("PutBlock(own block 5): %v", err)
	}
	p.s.mu.Lock()
	p.s.currentHeight = 5
	p.s.highestKnown = 5
	p.s.mu.Unlock()

	// A peer's block at height 6 whose parent is a DIFFERENT height-5 block.
	alt5 := r117_altHeaderFor(blocks[3].Header, root, 24)
	peer6Hdr := r117_altHeaderFor(alt5, root, 0)
	peer6 := &encoding.Block{Header: peer6Hdr}

	var rolledBackTo uint64
	p.s.SetOnForkRollback(func(h uint64) { rolledBackTo = h })

	if err := p.s.ProcessBlock(peer6); err != nil {
		t.Fatalf("ProcessBlock(peer block 6): %v (want nil after self-fork heal)", err)
	}

	p.s.mu.RLock()
	cur := p.s.currentHeight
	accepted := p.s.forkAccepted[5]
	p.s.mu.RUnlock()
	if cur != 4 {
		t.Fatalf("currentHeight = %d after self-fork heal, want 4 (rolled back below own block)", cur)
	}
	if !accepted {
		t.Fatal("forkAccepted[5] must be set after self-fork heal")
	}
	if rolledBackTo != 5 {
		t.Fatalf("OnForkRollback called with %d, want 5", rolledBackTo)
	}
	if _, err := p.bs.GetBlockByHeight(5); err == nil {
		t.Fatal("own block at height 5 must be deleted from the block store after rollback")
	}
}

// TestR117_ForeignForkStillNeedsPeerQuorum pins the safety boundary: a local
// block produced by ANOTHER validator is not auto-rolled-back on a single
// peer's word — the peerCount threshold logic still applies.
func TestR117_ForeignForkStillNeedsPeerQuorum(t *testing.T) {
	p, root, blocks := r117_seedChain(t, 4)
	// This node's validator is NOT the producer of the stored block.
	other := types.BytesToAddress([]byte{0xEE, 0xEE})
	p.s.SetValidatorAddress(other)

	ourHdr := r117_altHeaderFor(blocks[3].Header, root, 0)
	our5 := &encoding.Block{Header: ourHdr}
	if err := p.bs.PutBlock(our5); err != nil {
		t.Fatalf("PutBlock(block 5): %v", err)
	}
	p.s.mu.Lock()
	p.s.currentHeight = 5
	p.s.highestKnown = 5
	p.s.mu.Unlock()

	alt5 := r117_altHeaderFor(blocks[3].Header, root, 24)
	peer6 := &encoding.Block{Header: r117_altHeaderFor(alt5, root, 0)}

	if err := p.s.ProcessBlock(peer6); err == nil {
		t.Fatal("a single conflicting peer block must not roll back a foreign validator's block")
	}
	p.s.mu.RLock()
	cur := p.s.currentHeight
	accepted := p.s.forkAccepted[5]
	p.s.mu.RUnlock()
	if cur != 5 || accepted {
		t.Fatalf("foreign block must be kept: currentHeight=%d accepted=%v", cur, accepted)
	}
	if _, err := p.bs.GetBlockByHeight(5); err != nil {
		t.Fatalf("foreign block 5 must still be stored: %v", err)
	}
}

// TestR117_SelfForkAutoHealOnSameHeightConflict pins the same-height conflict
// helper (PutBlockWithIndex returned ErrBlockConflict): own block at height 5
// vs a validly signed competing block at the same height.
func TestR117_SelfForkAutoHealOnSameHeightConflict(t *testing.T) {
	p, root, blocks := r117_seedChain(t, 4)
	own := r117_testProposerAddr()
	p.s.SetValidatorAddress(own)

	ourHdr := r117_altHeaderFor(blocks[3].Header, root, 0)
	our5 := &encoding.Block{Header: ourHdr}
	if err := p.bs.PutBlock(our5); err != nil {
		t.Fatalf("PutBlock(own block 5): %v", err)
	}
	p.s.mu.Lock()
	p.s.currentHeight = 5
	p.s.highestKnown = 5
	p.s.mu.Unlock()

	conflictHdr := r117_altHeaderFor(blocks[3].Header, root, 24)
	conflictBlk := &encoding.Block{Header: conflictHdr}
	conflictHash := block.ComputeBlockHash(conflictBlk)

	var rolledBackTo uint64
	p.s.SetOnForkRollback(func(h uint64) { rolledBackTo = h })

	if !p.s.tryAcceptSelfSameHeightFork(conflictBlk, conflictHash) {
		t.Fatal("same-height conflict with own validator block must be accepted (heal)")
	}
	p.s.mu.RLock()
	cur := p.s.currentHeight
	accepted := p.s.forkAccepted[5]
	p.s.mu.RUnlock()
	if cur != 4 || !accepted || rolledBackTo != 5 {
		t.Fatalf("unexpected state after same-height heal: currentHeight=%d accepted=%v rolledBackTo=%d", cur, accepted, rolledBackTo)
	}
	if _, err := p.bs.GetBlockByHeight(5); err == nil {
		t.Fatal("own block at height 5 must be deleted after same-height heal")
	}

	// Negative control: the same situation with a foreign local block must not heal.
	p2, root2, blocks2 := r117_seedChain(t, 4)
	p2.s.SetValidatorAddress(types.BytesToAddress([]byte{0xEE, 0xEE}))
	our2 := &encoding.Block{Header: r117_altHeaderFor(blocks2[3].Header, root2, 0)}
	if err := p2.bs.PutBlock(our2); err != nil {
		t.Fatalf("PutBlock(foreign block 5): %v", err)
	}
	conflict2 := &encoding.Block{Header: r117_altHeaderFor(blocks2[3].Header, root2, 24)}
	if p2.s.tryAcceptSelfSameHeightFork(conflict2, block.ComputeBlockHash(conflict2)) {
		t.Fatal("foreign block must not be auto-healed by a single competing block")
	}
	if _, err := p2.bs.GetBlockByHeight(5); err != nil {
		t.Fatalf("foreign block 5 must still be stored: %v", err)
	}
}
