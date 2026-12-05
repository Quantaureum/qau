// Quantaureum Node source, version 1.0.0.
package node

// R8 audit regression: state-root enforcement detected after the block's state
// transition was committed must not bypass the rollback paths.
//
// Before the fix enforceStateRoot returned a bare error. ProcessBlock routes a
// failed apply through the M4-F1 rollback (rollbackFailedApply) only when the
// error wraps ErrStateRootMismatch, and rebuildRange only counted a failure
// and continued. A block rejected by enforcement therefore stayed committed:
// the live path re-executed on top of its own state on every retry, and a
// rebuild left the state ahead of a block the node itself had re-executed as
// non-matching, which the LastCommittedHeight guard then skipped forever.
//
// Covered here:
//   - ProcessBlock (non-strict live path): an enforcement rejection rolls the
//     state back and removes the rejected block, so a same-height retry does
//     not accumulate its effects;
//   - rebuildRange: an enforcement rejection rewinds the committed height,
//     fails closed, keeps the canonical block, and a retry starts from the
//     rolled-back state instead of skipping the rejected height;
//   - success path: an honest chain still rebuilds and verifies under
//     enforcement.

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// r8_rebuildStore rebuilds the canonical 3-block m4r chain (empty / tx /
// empty) into a fresh block store. When tamperHeight is non-zero the header
// state root of that height is replaced BEFORE the block is stored, so
// rebuildRange (which reads the store) re-executes a block whose header root
// disagrees with the local derivation.
func r8_rebuildStore(t *testing.T, tamperHeight uint64, tamperRoot types.Hash) (*block.BlockStore, []*encoding.Block) {
	t.Helper()
	scratch := block.NewBlockStore(db.NewMemDB())
	blocks := m4r_produce(t, scratch, false)

	bs := block.NewBlockStore(db.NewMemDB())
	for _, blk := range blocks {
		if tamperHeight != 0 && blk.Header.Height == tamperHeight {
			blk.Header.StateRoot = tamperRoot
		}
		if err := bs.PutBlockWithIndex(blk); err != nil {
			t.Fatalf("store block %d: %v", blk.Header.Height, err)
		}
	}
	return bs, blocks
}

// TestR8_EnforcementMismatchRollsBackStoreAndState is the live-path regression:
// with strictStateRoot disabled (the only way the enforcement branch is
// reachable in ProcessBlock) and enforcement armed, a mismatching block must be
// rejected as ErrStateRootMismatch and undone exactly like the strict path —
// otherwise every retry applies the same transition again on state that is
// already past the failed height.
func TestR8_EnforcementMismatchRollsBackStoreAndState(t *testing.T) {
	s, bs, _ := r38p1_08_newSyncerWithStore(t)
	defer s.Stop()
	s.SetStrictStateRoot(false)
	s.SetStateRootEnforcementHeight(1) // enforce from height 1 (the child block)

	blk, blkHash := m4f1_buildMismatchBlock(t, s, bs)

	addr := types.Address{0x79}
	baseline := big.NewInt(1000)
	s.stateDB.SetBalance(addr, new(big.Int).Set(baseline))
	if _, err := s.stateDB.CommitWithBlock(0); err != nil {
		t.Fatalf("baseline commit failed: %v", err)
	}

	for attempt := 1; attempt <= 2; attempt++ {
		// The empty fixture block has no transaction side effects, so stage the
		// mutation its execution would have made. This gives the commit a
		// before-image, exactly like the strict M4-F1 regression.
		s.stateDB.AddBalance(addr, big.NewInt(100))

		err := s.ProcessBlock(blk)
		if err == nil {
			t.Fatalf("attempt %d: expected an enforcement rejection, got nil", attempt)
		}
		if !errors.Is(err, ErrStateRootMismatch) {
			t.Fatalf("attempt %d: enforcement error must wrap ErrStateRootMismatch so the M4-F1 rollback runs, got %v", attempt, err)
		}
		if !strings.Contains(err.Error(), "stateRoot enforcement") {
			t.Fatalf("attempt %d: rejection did not come from the enforcement branch: %v", attempt, err)
		}
		if got := s.stateDB.GetBalance(addr); got.Cmp(baseline) != 0 {
			t.Fatalf("attempt %d: balance = %s, want %s — the enforcement rejection was not rolled back",
				attempt, got, baseline)
		}
		if got := s.stateDB.LastCommittedHeight(); got != 0 {
			t.Fatalf("attempt %d: state advanced to height %d, want 0", attempt, got)
		}
		if exists, _ := bs.HasBlock(blkHash); exists {
			t.Fatalf("attempt %d: rejected block stayed in the canonical store", attempt)
		}
	}
}

// TestR8_EnforcementMismatchRollbackInRebuild is the rebuild regression: a
// canonical block rejected by enforcement during rebuildRange must rewind the
// committed height and stop the range fail-closed. Before the fix the loop
// merely counted the failure and continued, so the state stayed past the
// rejected height and every later rebuild skipped it via the
// LastCommittedHeight guard.
func TestR8_EnforcementMismatchRollbackInRebuild(t *testing.T) {
	tampered := types.Hash{0x99}
	bs, _ := r8_rebuildStore(t, 2, tampered)

	s := m4r_newSyncer(t, bs)
	defer s.Stop()
	s.SetStateRootEnforcementHeight(1)

	if ok := s.rebuildRange(1, 3); ok {
		t.Fatal("rebuildRange must fail closed when enforcement rejects a canonical block")
	}
	if got := s.stateDB.LastCommittedHeight(); got != 1 {
		t.Fatalf("state stayed committed at height %d, want 1 — the rejected block's transition was not rolled back", got)
	}
	if got := s.stateDB.GetBalance(m4rReceiver); got.Sign() != 0 {
		t.Fatalf("block 2's effects survived the rollback: receiver balance=%s, want 0", got)
	}
	s.mu.RLock()
	verified := s.stateVerifiedHeight
	s.mu.RUnlock()
	if verified != 0 {
		t.Fatalf("a rebuild stopped by enforcement must not mark the range verified; stateVerifiedHeight=%d", verified)
	}
	// The rejected block is canonical chain data stored by an earlier
	// download; this path must not delete it (unlike ProcessBlock's M4-F1).
	if blk, err := bs.GetBlockByHeight(2); err != nil || blk == nil {
		t.Fatalf("the rejected block must remain in the canonical store: %v", err)
	}

	// Deterministic retry: the same rejected block is re-applied from the
	// rolled-back base (not skipped) and fails again, without advancing state.
	if ok := s.rebuildRange(1, 3); ok {
		t.Fatal("rebuildRange must keep failing while the canonical block mismatches")
	}
	if got := s.stateDB.LastCommittedHeight(); got != 1 {
		t.Fatalf("retry left the state at height %d, want 1 — the rolled-back base was not reused", got)
	}

	// The rolled-back base is intact: once the mismatch is no longer enforced
	// (operator intervention / corrected block), the same range rebuilds and
	// verifies, proving the failed attempt left no partial state.
	s.SetStateRootEnforcementHeight(0)
	if ok := s.rebuildRange(1, 3); !ok {
		t.Fatal("a retry over the rolled-back base must rebuild once enforcement no longer rejects the block")
	}
	if got := s.stateDB.LastCommittedHeight(); got != 3 {
		t.Fatalf("retry state height = %d, want 3", got)
	}
	if got := s.stateDB.GetBalance(m4rReceiver); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("receiver balance after successful rebuild = %s, want 1000", got)
	}
}

// TestR8_EnforcementHonestRebuildUnchanged is the success-path control: an
// honest chain still rebuilds and marks the range verified under enforcement,
// so the fail-closed handling cannot be satisfied by rejecting everything.
func TestR8_EnforcementHonestRebuildUnchanged(t *testing.T) {
	bs, _ := r8_rebuildStore(t, 0, types.Hash{})

	s := m4r_newSyncer(t, bs)
	defer s.Stop()
	s.SetStateRootEnforcementHeight(1)

	if ok := s.rebuildRange(1, 3); !ok {
		t.Fatal("an honest chain must rebuild and verify under enforcement")
	}
	if got := s.stateDB.LastCommittedHeight(); got != 3 {
		t.Fatalf("honest rebuild state height = %d, want 3", got)
	}
	s.mu.RLock()
	verified := s.stateVerifiedHeight
	s.mu.RUnlock()
	if verified != 3 {
		t.Fatalf("honest rebuild must mark verified=3, got %d", verified)
	}
}
