package state

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// R24-CRITICAL regression: RevertToSnapshot must discard mutations made
// through cached *Account pointers, not just the dirtyAccounts map.
func TestR24_SnapshotRevertRestoresCachedAccount(t *testing.T) {
	sdb := NewStateDB(db.NewMemDB())
	addr := types.BytesToAddress([]byte{0x24})
	sdb.SetBalance(addr, big.NewInt(100))
	sdb.SetNonce(addr, 1)
	if _, err := sdb.Commit(1); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	id := sdb.Snapshot()
	sdb.SetBalance(addr, big.NewInt(999))
	sdb.SetNonce(addr, 2)
	sdb.RevertToSnapshot(id)

	if got := sdb.GetBalance(addr); got.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("balance after revert = %v, want 100", got)
	}
	if got := sdb.GetNonce(addr); got != 1 {
		t.Fatalf("nonce after revert = %d, want 1", got)
	}
}
