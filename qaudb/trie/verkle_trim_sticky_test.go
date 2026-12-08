//go:build !integration

// Quantaureum Node source, version 1.0.0.
package trie

// Sticky-error window regression (TrimNodeCache safety): while
// pendingBatchErr is set, recordPendingWrite drops every further append, but
// storeNode has ALREADY stored those node versions in the in-memory cache
// t.db. The versions are therefore CACHE-ONLY — the pending batch never
// carried them and the persistent DB has never seen them.
//
// The defect: Flush()'s retained-batch retry could succeed, clear the sticky
// error, and return nil — reporting a durable commit while the skipped
// versions were durable nowhere. The next TrimNodeCache (which keeps only the
// current root entry) then destroyed the cache-only copies: every later read
// of a lost node hit cache miss + DB miss, and the tree's root computation
// diverged permanently.
//
// The fix fails closed: Flush returns an error (sticky error retained) while
// skipped writes are outstanding, and TrimNodeCache refuses to run.

import (
	"fmt"
	"sync"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
)

// stickyTestDB wraps a Database and lets tests arm a one-shot failure on the
// next batch Put, simulating a transient batch-append I/O error. Subsequent
// appends succeed, which is exactly the sticky-window shape: the first error
// sets pendingBatchErr, everything after it is skipped by recordPendingWrite.
type stickyTestDB struct {
	db.Database
	mu       sync.Mutex
	failNext int
}

func (s *stickyTestDB) NewBatch() db.Batch {
	return &stickyTestBatch{Batch: s.Database.NewBatch(), parent: s}
}

func (s *stickyTestDB) armFailures(n int) {
	s.mu.Lock()
	s.failNext = n
	s.mu.Unlock()
}

func (s *stickyTestDB) takeFailure() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNext > 0 {
		s.failNext--
		return true
	}
	return false
}

type stickyTestBatch struct {
	db.Batch
	parent *stickyTestDB
}

func (b *stickyTestBatch) Put(key, value []byte) error {
	if b.parent.takeFailure() {
		return fmt.Errorf("simulated transient batch append failure")
	}
	return b.Batch.Put(key, value)
}

// TestFlushSkippedWritesFailClosedAndTrimRefuses pins the sticky-window
// contract end to end: the Flush that retries a retained batch after skipped
// writes must NOT report success, the trim must refuse to run, and the
// cache-only versions must still be readable from the intact cache.
func TestFlushSkippedWritesFailClosedAndTrimRefuses(t *testing.T) {
	persistentDB := &stickyTestDB{Database: db.NewMemDB()}
	tree := NewVerkleTree(MaxTreeDepth, persistentDB)

	keys := generateTestKeysR12003(4)
	values := [][]byte{[]byte("v0"), []byte("v1"), []byte("v2"), []byte("v3")}

	// Block 0 analog: writes append cleanly (batch holds them, not yet
	// durable — no Flush yet).
	if err := tree.Put(keys[0], values[0]); err != nil {
		t.Fatalf("Put(%x): %v", keys[0], err)
	}
	if err := tree.Put(keys[1], values[1]); err != nil {
		t.Fatalf("Put(%x): %v", keys[1], err)
	}

	// Arm exactly one batch-append failure, then write more. The failing
	// append sets the sticky error; every further append of this Put (and of
	// the next one) is skipped — those node versions become cache-only.
	persistentDB.armFailures(1)
	if err := tree.Put(keys[2], values[2]); err != nil {
		t.Fatalf("Put itself must not fail (error is captured): %v", err)
	}
	if err := tree.Put(keys[3], values[3]); err != nil {
		t.Fatalf("Put under sticky error must not fail: %v", err)
	}

	cacheBefore := tree.NodeCount()
	if cacheBefore <= 0 {
		t.Fatalf("expected non-empty node cache, got %d", cacheBefore)
	}

	// Flush: the retained batch Write succeeds, but writes were skipped
	// under the sticky error and are durable nowhere — Flush must fail
	// closed instead of reporting a clean commit.
	flushErr := tree.Flush()
	if flushErr == nil {
		t.Fatal("Flush reported success while node writes skipped under a sticky append error are durable nowhere (fail-open defect)")
	}
	t.Logf("OK: Flush failed closed: %v", flushErr)

	// The trim must refuse: dropping cache entries now would destroy the
	// cache-only versions permanently.
	if removed := tree.TrimNodeCache(); removed != 0 {
		t.Fatalf("TrimNodeCache ran with an unresolved sticky error: dropped %d entries that include cache-only versions", removed)
	}
	if after := tree.NodeCount(); after != cacheBefore {
		t.Fatalf("cache changed across refused trim: before=%d after=%d", cacheBefore, after)
	}

	// The cache-only versions must still be served by the intact cache.
	for i := 2; i <= 3; i++ {
		got, err := tree.Get(keys[i])
		if err != nil {
			t.Fatalf("Get(%x) after failed flush: %v", keys[i], err)
		}
		if string(got) != string(values[i]) {
			t.Fatalf("Get(%x) = %q, want %q (cache-only version lost)", keys[i], got, values[i])
		}
	}
}

// TestFlushStickyCleanRetryStillSucceeds pins the pre-existing R36 recovery
// path the fail-closed guard must not break: when the sticky error is set but
// NO writes were skipped under it, a successful retained-batch retry still
// clears the sticky error, returns nil, and re-enables trimming.
func TestFlushStickyCleanRetryStillSucceeds(t *testing.T) {
	persistentDB := &stickyTestDB{Database: db.NewMemDB()}
	tree := NewVerkleTree(MaxTreeDepth, persistentDB)

	keys := generateTestKeysR12003(2)

	// First Put appends cleanly. Then arm a failure, flush, and retry:
	// producing a sticky error with zero skipped writes requires the error to
	// be recorded by the LAST append of a Put, so force it via the direct
	// error path — record a sticky error manually while the batch holds the
	// writes of Put(keys[0]) and nothing has been skipped.
	if err := tree.Put(keys[0], []byte("v0")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	tree.pendingBatchMu.Lock()
	tree.pendingBatchErr = fmt.Errorf("simulated prior append error (no writes skipped)")
	tree.pendingBatchMu.Unlock()

	if err := tree.Flush(); err != nil {
		t.Fatalf("clean sticky retry must succeed, got: %v", err)
	}

	// Normal operation resumes: a fresh Put + Flush persists durably.
	if err := tree.Put(keys[1], []byte("v1")); err != nil {
		t.Fatalf("Put after recovery: %v", err)
	}
	if err := tree.Flush(); err != nil {
		t.Fatalf("Flush after recovery: %v", err)
	}
	if removed := tree.TrimNodeCache(); removed <= 0 {
		t.Fatalf("trim must be re-enabled after a clean flush (removed=%d)", removed)
	}

	got, err := tree.Get(keys[1])
	if err != nil || string(got) != "v1" {
		t.Fatalf("Get after trim = %q, %v (want v1, nil)", got, err)
	}
}
