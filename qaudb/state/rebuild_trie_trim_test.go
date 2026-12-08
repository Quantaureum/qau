// Quantaureum Node source, version 1.0.0.
package state

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
)

// Tests for the bounded Verkle-tree rebuild (rebuildTrieFromAccountsLocked).
//
// Background: the rebuild re-Puts every durable account into a fresh tree
// after a crash left the commit-pending marker behind. Nothing bounded the
// rebuilt tree's in-memory node cache during that loop: a node restarting on
// a multi-hundred-thousand-account state regrew the whole tree's node
// versions in one boot (multi-GB), and under an OOM-kill loop each restart
// paid that cost again before a single replay commit could trim — net
// progress per restart approached zero. The rebuild now Flushes (making the
// staged node versions durable) and trims the node cache periodically, so
// the boot peak is bounded by the flush interval instead of the state size.
//
// The trim is safe because every staged version is durable after Flush()
// and re-loadable on demand via the tree's persistent-DB fallback (the same
// contract StateDB.CommitWithBlock relies on for its post-commit trim).

// TestRebuildTrieDefaultIntervalGuard pins the production flush interval:
// changing it is a memory/throughput tradeoff decision, not a drive-by.
func TestRebuildTrieDefaultIntervalGuard(t *testing.T) {
	if rebuildTrieFlushInterval != 50_000 {
		t.Fatalf("rebuildTrieFlushInterval = %d, want 50000 (changing it changes the boot memory peak)", rebuildTrieFlushInterval)
	}
}

// TestRebuildTrieBoundedDuringRecovery drives RecoverConsistency through the
// marker-triggered rebuild on a state of many accounts and asserts:
//  1. the rebuild succeeds and reproduces the pre-crash root exactly
//     (correctness guard — the trim must never change the tree), and
//  2. the rebuilt tree's in-memory node cache is nearly empty afterwards
//     (bounded boot peak), instead of holding every node version of the
//     whole tree.
func TestRebuildTrieBoundedDuringRecovery(t *testing.T) {
	prevInterval := rebuildTrieFlushInterval
	rebuildTrieFlushInterval = 8 // exercise many flush+trim rounds
	t.Cleanup(func() { rebuildTrieFlushInterval = prevInterval })

	memDB := db.NewMemDB()
	s := NewStateDB(memDB)

	const accounts = 300
	for i := 0; i < accounts; i++ {
		addr := testAddr(byte(i))
		acc := NewAccount()
		acc.Balance = big.NewInt(int64(i + 1))
		s.SetAccount(addr, acc)
	}
	rootBefore, err := s.Commit()
	if err != nil {
		t.Fatalf("seed: Commit failed: %v", err)
	}

	// Simulate a crash between the durable account batch write and the
	// Verkle tree update + marker clear: the marker alone is enough to make
	// the next startup re-enter the rebuild path.
	if err := memDB.Put(commitPendingKey, []byte{1}); err != nil {
		t.Fatalf("seed: failed to write commit-pending marker: %v", err)
	}

	reopened, err := OpenStateDB(memDB)
	if err != nil {
		t.Fatalf("OpenStateDB (rebuild) failed: %v", err)
	}
	if got := reopened.Root(); got != rootBefore {
		t.Fatalf("rebuilt root %s does not match pre-crash root %s — trim changed the tree", got, rootBefore)
	}

	// The marker must be cleared and the tree cache bounded. An untrimmed
	// rebuild leaves ~every node version of the tree in memory (hundreds of
	// entries for this state); the bounded rebuild keeps only the root entry
	// (plus, transiently, whatever the last flush window staged — but the
	// final trim after the loop leaves only the root).
	nodeCount := reopened.stateTrie.NodeCount()
	if nodeCount > 16 {
		t.Fatalf("rebuilt tree node cache holds %d entries, want <= 16 — the rebuild was not trimmed (boot memory peak unbounded)", nodeCount)
	}
}
