// Quantaureum Node source, version 1.0.0.
package state

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// The state trie's in-memory node-version cache grows unboundedly with
// committed height: every commit stores new versions for every internal node
// on each changed account's trie path and nothing evicts old versions
// (~8KB per internal-node version). CommitWithBlock must bound the cache:
// after a durable commit (all cached versions already Flushed to the
// persistent DB), a cache above trieNodeCacheTrimThreshold is trimmed down to
// the current root entry, and trimmed versions reload from disk on demand.
//
// TestCommitWithBlockTrimsTrieNodeCacheWhenOverThreshold drives a
// block-by-block replay with an artificially low threshold and asserts:
//  1. the trim fires — the cache stays tiny after every commit instead of
//     accumulating one new node-version set per block (the unbounded-growth
//     failure mode), and
//  2. state consistency survives repeated trims — every account's balance
//     still reads back with the exact post-replay value, through a trie whose
//     interior nodes were dropped and reloaded from the persistent DB.
func TestCommitWithBlockTrimsTrieNodeCacheWhenOverThreshold(t *testing.T) {
	s := NewStateDB(db.NewMemDB())

	origThreshold := trieNodeCacheTrimThreshold
	trieNodeCacheTrimThreshold = 2
	defer func() { trieNodeCacheTrimThreshold = origThreshold }()

	const numAccounts = 24
	addresses := make([]types.Address, 0, numAccounts)
	for i := 0; i < numAccounts; i++ {
		addresses = append(addresses, types.BytesToAddress([]byte{0xa0, byte(i)}))
	}

	// Seed a baseline so every replayed block mutates an existing account
	// (the real full-replay shape), then commit block 0.
	for i, addr := range addresses {
		s.SetBalance(addr, big.NewInt(int64(1000+i)))
	}
	if _, err := s.CommitWithBlock(0); err != nil {
		t.Fatalf("seed CommitWithBlock(0): %v", err)
	}

	for h := uint64(1); h <= numAccounts; h++ {
		if err := s.AddBalance(addresses[h-1], big.NewInt(1)); err != nil {
			t.Fatalf("AddBalance block %d: %v", h, err)
		}
		if _, err := s.CommitWithBlock(h); err != nil {
			t.Fatalf("CommitWithBlock(%d): %v", h, err)
		}
		// A single account update writes a handful of node versions
		// (leaf + interior path). With the trim firing, the cache is pinned
		// near the root entry; without it, it grows by one version set per
		// block without bound. The bound here tolerates one un-trimmed
		// block's worth of path nodes on top of the root entry.
		const cacheCeiling = 16
		if n := s.stateTrie.NodeCount(); n > cacheCeiling {
			t.Fatalf("trie node cache not trimmed: %d entries after commit of block %d (threshold %d, ceiling %d) — unbounded growth",
				n, h, trieNodeCacheTrimThreshold, cacheCeiling)
		}
	}

	// Post-replay consistency: every balance must read back with the exact
	// expected value through the trimmed-and-reloaded trie. Block h credited
	// addresses[h-1] for h in 1..numAccounts, so every account holds exactly
	// one extra unit over its seeded balance.
	for i, addr := range addresses {
		want := int64(1000 + i + 1)
		if got := s.GetBalance(addr); got.Cmp(big.NewInt(want)) != 0 {
			t.Fatalf("balance drift for account %d after repeated trims: got %s, want %d", i, got, want)
		}
	}
}
