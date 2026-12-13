// Quantaureum Node source, version 1.0.0.
// Package state — regression tests for WipeAllState on prefixes larger than
// a single iterator window. The production incident: a "vnode:" family with
// millions of keys made every delete round construct an iterator that hit
// the backend's 100K materialization cap, so the wipe aborted with
// "iterator truncated at max iteration limit" and the node refused to boot.
// deleteAllWithPrefix must treat truncation as "more rounds needed", never
// as a fatal error.
package state

import (
	"fmt"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/trie"
)

// largePrefixTestKeyCount exceeds the bbolt backend's internal iterator
// materialization cap (100K) so a single-pass implementation would
// necessarily see ErrIteratorTruncated.
const largePrefixTestKeyCount = 105000

// wipeTestKey builds the i-th synthetic key under a prefix. Keys are a fixed
// width so lexicographic iteration is unambiguous and each round of the
// delete loop observes a disjoint key set.
func wipeTestKey(prefix []byte, i int) []byte {
	key := make([]byte, 0, len(prefix)+10)
	key = append(key, prefix...)
	key = append(key, []byte(fmt.Sprintf("%010d", i))...)
	return key
}

// countPrefixKeys counts durable keys under prefix by full scan. It uses the
// caller-controlled limit iterator with limit=0 (unlimited): the default
// NewIterator caps materialization at 100K entries on the bolt backend and
// would itself truncate while verifying the pre-wipe 105K fixture.
func countPrefixKeys(t *testing.T, d db.Database, prefix []byte) int {
	t.Helper()
	n := 0
	iter := d.NewIteratorWithLimit(prefix, nil, 0)
	defer iter.Release()
	for iter.Next() {
		n++
	}
	if err := iter.Error(); err != nil {
		t.Fatalf("verification iterator over prefix %q: %v", prefix, err)
	}
	return n
}

// seedKeysViaBatches writes count keys under prefix using write batches so
// the fixture does not pay one fsync per key (a plain-Put loop would make a
// 105K-key bolt-backed fixture take tens of minutes on a development
// machine). Batches stay under MaxBatchOps.
func seedKeysViaBatches(t *testing.T, d db.Database, prefix []byte, count int) {
	t.Helper()
	const perBatch = 40000
	batch := d.NewBatch()
	for i := 0; i < count; i++ {
		if err := batch.Put(wipeTestKey(prefix, i), []byte{0x01}); err != nil {
			t.Fatalf("seed batch Put(%d): %v", i, err)
		}
		if (i+1)%perBatch == 0 {
			if err := batch.Write(); err != nil {
				t.Fatalf("seed batch write at %d: %v", i, err)
			}
			batch.Reset()
		}
	}
	if err := batch.Write(); err != nil {
		t.Fatalf("seed final batch write: %v", err)
	}
}

// TestDeleteAllWithPrefix_LargerThanIteratorWindow drives deleteAllWithPrefix
// directly with a key family larger than the backend iterator window on both
// in-memory and bolt-backed databases, asserting the prefix is fully emptied.
func TestDeleteAllWithPrefix_LargerThanIteratorWindow(t *testing.T) {
	prefix := []byte("wipetest:")
	backends := map[string]func(t *testing.T) db.Database{
		"memdb": func(t *testing.T) db.Database {
			t.Helper()
			return db.NewMemDB()
		},
		"boltdb": func(t *testing.T) db.Database {
			t.Helper()
			bdb, err := db.NewBoltDB(t.TempDir())
			if err != nil {
				t.Fatalf("NewBoltDB: %v", err)
			}
			t.Cleanup(func() { _ = bdb.Close() })
			return bdb
		},
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			d := open(t)
			seedKeysViaBatches(t, d, prefix, largePrefixTestKeyCount)
			if got := countPrefixKeys(t, d, prefix); got != largePrefixTestKeyCount {
				t.Fatalf("precondition: %d keys under prefix, want %d", got, largePrefixTestKeyCount)
			}

			if err := deleteAllWithPrefix(d, prefix); err != nil {
				t.Fatalf("deleteAllWithPrefix: %v", err)
			}
			if got := countPrefixKeys(t, d, prefix); got != 0 {
				t.Fatalf("prefix still holds %d keys after deleteAllWithPrefix, want 0", got)
			}
		})
	}
}

// TestWipeAllState_LargeVnodeFamilySurvives pins the end-to-end production
// scenario end to end: a StateDB whose durable "vnode:" family exceeds the
// iterator window wipes cleanly (every state-owned prefix empty, no error),
// instead of failing with an iterator truncation error and leaving the node
// unable to boot. Small values keep the 105K-key fixture light enough for a
// regular development machine.
func TestWipeAllState_LargeVnodeFamilySurvives(t *testing.T) {
	for name, open := range map[string]func(t *testing.T) db.Database{
		"memdb": func(t *testing.T) db.Database {
			t.Helper()
			return db.NewMemDB()
		},
		"boltdb": func(t *testing.T) db.Database {
			t.Helper()
			bdb, err := db.NewBoltDB(t.TempDir())
			if err != nil {
				t.Fatalf("NewBoltDB: %v", err)
			}
			t.Cleanup(func() { _ = bdb.Close() })
			return bdb
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := open(t)
			s := NewStateDB(raw)
			seedKeysViaBatches(t, raw, []byte(trie.VnodePrefix), largePrefixTestKeyCount)
			if got := countPrefixKeys(t, raw, []byte(trie.VnodePrefix)); got != largePrefixTestKeyCount {
				t.Fatalf("precondition: %d vnode keys, want %d", got, largePrefixTestKeyCount)
			}

			if err := s.WipeAllState(); err != nil {
				t.Fatalf("WipeAllState: %v", err)
			}
			for _, prefix := range stateWipePrefixes() {
				if got := countPrefixKeys(t, raw, prefix); got != 0 {
					t.Fatalf("prefix %q still holds %d keys after WipeAllState, want 0", prefix, got)
				}
			}
		})
	}
}
