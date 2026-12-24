// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"testing"
)

// Regression test for
// txpool/eviction-detaches-sender-list-orphans-admitted-tx
// (fresh-2026-12-16 run-05): when capacity eviction removes a sender's last
// transaction it also deletes p.pending[sender]. The admission path must
// re-register the sender's list before inserting the new transaction, so the
// admitted transaction is reachable via p.pending and selected for a block.
func TestRun05_EvictionDetachListKeepsNewTxReachable(t *testing.T) {
	resetKeypairCache()
	state := newMockState()
	validator := testValidator(1)
	pool := NewTxPoolWithConfig(validator, state, 1, 10)

	addr := getCachedSender(t, 7)
	state.SetBalance(addr, parseBig("1000000000000000000000000"))
	state.SetNonce(addr, 0)

	tx1 := createTestTransaction(t, 7, 0, 100, 21000, 0)
	if err := pool.Add(tx1); err != nil {
		t.Fatalf("Add tx1 failed: %v", err)
	}

	// tx2 from the same sender targets a new nonce and a higher price, so the
	// pool-full eviction removes tx1 — the sender's only pending transaction.
	tx2 := createTestTransaction(t, 7, 1, 1000, 21000, 0)
	if err := pool.Add(tx2); err != nil {
		t.Fatalf("Add tx2 failed: %v", err)
	}

	if pool.Get(tx2.Hash()) == nil {
		t.Fatal("tx2 should remain in p.all after eviction")
	}
	pool.mu.RLock()
	list := pool.pending[addr]
	pool.mu.RUnlock()
	if list == nil || list.Get(tx2.Nonce) == nil {
		t.Fatal("tx2 was accepted but is not reachable through p.pending: sender list detached by eviction")
	}
}
