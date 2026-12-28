// Quantaureum Node source, version 1.0.0.
package state

import (
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// TestRun18_GetCommittedStateIsTransactionScoped verifies that the EIP-2200
// original value is the value at the start of the current transaction, not the
// value committed at the start of the block.
func TestRun18_GetCommittedStateIsTransactionScoped(t *testing.T) {
	SetTxScopedOriginalStorageEnabled(true)
	t.Cleanup(func() { SetTxScopedOriginalStorageEnabled(false) })
	sdb := NewStateDB(db.NewMemDB())
	addr := testAddr(0x91)
	var key, valA, valB, valC types.Hash
	key[0] = 0x01
	valA[0] = 0xaa
	valB[0] = 0xbb
	valC[0] = 0xcc

	sdb.SetStorage(addr, key, valA)
	if _, err := sdb.Commit(1); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	sdb.ClearTxState()

	// Transaction 1 writes B; its original value must be A.
	sdb.SetStorage(addr, key, valB)
	if got := sdb.GetCommittedState(addr, key); got != valA {
		t.Fatalf("tx1 original = %x, want %x", got, valA)
	}
	sdb.ClearTxState()

	// Transaction 2 starts after tx1's write B: original must now be B.
	if got := sdb.GetCommittedState(addr, key); got != valB {
		t.Fatalf("tx2 original before write = %x, want %x", got, valB)
	}
	sdb.SetStorage(addr, key, valC)
	if got := sdb.GetCommittedState(addr, key); got != valB {
		t.Fatalf("tx2 original after write = %x, want %x", got, valB)
	}
}

func TestRun18_LegacyCommittedStateDefault(t *testing.T) {
	SetTxScopedOriginalStorageEnabled(false)
	sdb := NewStateDB(db.NewMemDB())
	addr := testAddr(0x92)
	var key, valA, valB types.Hash
	key[0] = 0x01
	valA[0] = 0xaa
	valB[0] = 0xbb
	sdb.SetStorage(addr, key, valA)
	if _, err := sdb.Commit(1); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	sdb.ClearTxState()
	sdb.SetStorage(addr, key, valB)
	// Legacy default: pre-block committed value, not the tx-start live value.
	if got := sdb.GetCommittedState(addr, key); got != valA {
		t.Fatalf("legacy original = %x, want %x", got, valA)
	}
}
