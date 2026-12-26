package state

import (
	"errors"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

// R25: Commit must not clear pendingCodeWrites before batch.Write succeeds,
// otherwise a failed write leaves dirty accounts (retryable) without the code.
func TestR25_PendingCodeSurvivesFailedCommit(t *testing.T) {
	underlying := db.NewMemDB()
	failing := &failingBatchDB{
		Database:     underlying,
		writeFailure: errors.New("simulated batch.Write failure (R25)"),
	}
	sdb := NewStateDB(failing)
	addr := testAddr(0x77)
	code := []byte{0x60, 0x00, 0x60, 0x00, 0xf3}
	sdb.SetBalance(addr, big.NewInt(1000))
	sdb.SetCode(addr, code)
	codeHash := types.Keccak256Hash(code)

	if _, err := sdb.Commit(); err == nil {
		t.Fatal("expected Commit to fail when batch.Write fails")
	}
	sdb.mu.RLock()
	_, kept := sdb.pendingCodeWrites[codeHash]
	sdb.mu.RUnlock()
	if !kept {
		t.Fatal("pendingCodeWrites was cleared before batch.Write succeeded")
	}
}
