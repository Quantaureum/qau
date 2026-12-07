//go:build !integration

// Quantaureum Node source, version 1.0.0.
package trie

import (
	"bytes"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// The Verkle tree's in-memory node cache (t.db) retains every node version
// ever written: each committed block stores a new version for every internal
// node on each changed account's trie path, and nothing evicts the old
// versions. At ~8KB per internal-node version this grows unboundedly with
// replayed height (a multi-hundred-thousand-block full replay retains tens of
// GB). TrimNodeCache bounds it: drop all cached versions except the current
// root's, relying on the AUDIT DATA-02 persistentDB fallback in getNode to
// reload trimmed nodes on demand.
//
// These tests pin the trim contract:
//   - the current root stays readable and its hash is unchanged,
//   - every trimmed node reloads from persistentDB with its original value,
//   - the tree keeps accepting new Puts after a trim and stays consistent
//     with a from-disk rebuilt tree,
//   - trees without a persistentDB are left untouched (t.db is their only
//     storage; trimmed versions could never be reloaded).

// TestTrimNodeCacheReloadsTrimmedNodesFromPersistentDB verifies that after a
// trim the root entry is the only cache survivor, the root hash is unchanged,
// and every pre-trim key still reads back correctly through the persistentDB
// fallback path (walk descends via getNode, which re-populates the cache).
func TestTrimNodeCacheReloadsTrimmedNodesFromPersistentDB(t *testing.T) {
	persistentDB := db.NewMemDB()
	tree := NewVerkleTree(MaxTreeDepth, persistentDB)

	keys := generateTestKeysR12003(8)
	values := make([][]byte, len(keys))
	for i, k := range keys {
		values[i] = []byte{byte('a' + i), byte(i)}
		if err := tree.Put(k, values[i]); err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
	}
	if err := tree.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	before := tree.NodeCount()
	if before <= 1 {
		t.Fatalf("precondition: expected multiple cached node versions, got %d", before)
	}
	rootBefore := tree.Root()

	removed := tree.TrimNodeCache()
	if removed != before-1 {
		t.Fatalf("TrimNodeCache removed %d entries, want %d (cache %d -> 1)", removed, before-1, before)
	}
	if got := tree.NodeCount(); got != 1 {
		t.Fatalf("cache has %d entries after trim, want 1 (root entry only)", got)
	}
	if rootAfter := tree.Root(); rootAfter != rootBefore {
		t.Fatalf("root changed across trim: before=%x after=%x", rootBefore, rootAfter)
	}

	// Every trimmed version must reload from persistentDB: the cache holds
	// only the root entry, so descending to any leaf goes through getNode's
	// persistentDB fallback.
	for i, k := range keys {
		got, err := tree.Get(k)
		if err != nil {
			t.Fatalf("Get key %d after trim: %v", i, err)
		}
		if !bytes.Equal(got, values[i]) {
			t.Fatalf("Get key %d after trim: got %x, want %x", i, got, values[i])
		}
	}

	// Reloaded nodes are re-cached on demand.
	if got := tree.NodeCount(); got <= 1 {
		t.Fatalf("cache did not re-populate on post-trim reads: %d entries", got)
	}
}

// TestTrimNodeCacheThenPutMatchesFreshRebuild verifies the tree stays
// consistent across repeated commit+trim cycles: after several
// update/Flush/trim rounds, the trimmed tree's root equals the root a fresh
// tree rebuilt from the same persistentDB computes, and values read back.
func TestTrimNodeCacheThenPutMatchesFreshRebuild(t *testing.T) {
	persistentDB := db.NewMemDB()
	tree := NewVerkleTree(MaxTreeDepth, persistentDB)

	keys := generateTestKeysR12003(6)
	for round := 0; round < 4; round++ {
		for i, k := range keys {
			val := []byte{byte(round), byte(i)}
			if err := tree.Put(k, val); err != nil {
				t.Fatalf("round %d Put %d: %v", round, i, err)
			}
		}
		if err := tree.Flush(); err != nil {
			t.Fatalf("round %d Flush: %v", round, err)
		}
		if removed := tree.TrimNodeCache(); removed < 1 {
			t.Fatalf("round %d: TrimNodeCache removed %d entries, want >= 1", round, removed)
		}
	}

	root := tree.Root()
	for i, k := range keys {
		got, err := tree.Get(k)
		if err != nil {
			t.Fatalf("Get key %d after final trim: %v", i, err)
		}
		if want := []byte{3, byte(i)}; !bytes.Equal(got, want) {
			t.Fatalf("Get key %d: got %x, want %x", i, got, want)
		}
	}

	// A fresh tree over the same persistentDB rebuilds from disk (including
	// the durable _root_ anchor) and must agree with the trimmed tree.
	rebuilt := NewVerkleTree(MaxTreeDepth, persistentDB)
	if rebuilt.Root() != root {
		t.Fatalf("root divergence after trims: trimmed=%x rebuilt-from-disk=%x", root, rebuilt.Root())
	}
}

// TestTrimNodeCacheWithoutPersistentDBIsNoOp pins the safety guard: a tree
// without a persistentDB has no fallback storage, so trimming would destroy
// data — the method must refuse and leave the cache intact.
func TestTrimNodeCacheWithoutPersistentDBIsNoOp(t *testing.T) {
	tree := NewVerkleTree(MaxTreeDepth)

	keys := generateTestKeysR12003(4)
	for i, k := range keys {
		if err := tree.Put(k, []byte{byte(i)}); err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
	}

	before := tree.NodeCount()
	if removed := tree.TrimNodeCache(); removed != 0 {
		t.Fatalf("TrimNodeCache on a memory-only tree removed %d entries, want 0 (no-op)", removed)
	}
	if after := tree.NodeCount(); after != before {
		t.Fatalf("cache size changed on a memory-only tree: %d -> %d", before, after)
	}
	for i, k := range keys {
		got, err := tree.Get(k)
		if err != nil {
			t.Fatalf("Get key %d: %v", i, err)
		}
		if want := []byte{byte(i)}; !bytes.Equal(got, want) {
			t.Fatalf("Get key %d: got %x, want %x", i, got, want)
		}
	}
}

// TestTrimNodeCacheEmptyTree pins the empty-tree edge: nothing cached, nothing
// removed, root stays zero.
func TestTrimNodeCacheEmptyTree(t *testing.T) {
	persistentDB := db.NewMemDB()
	tree := NewVerkleTree(MaxTreeDepth, persistentDB)

	if removed := tree.TrimNodeCache(); removed != 0 {
		t.Fatalf("TrimNodeCache on an empty tree removed %d entries, want 0", removed)
	}
	if root := tree.Root(); root != (types.Hash{}) {
		t.Fatalf("empty tree root disturbed by trim: %x", root)
	}
}
