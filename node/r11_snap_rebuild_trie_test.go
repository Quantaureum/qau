// Quantaureum Node source, version 1.0.0.
package node

import (
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// Run-11 audit: the snap root-verification probe (RebuildTrieFromAccounts)
// installs the rebuilt trie as the live stateTrie. When the rebuilt root then
// mismatches the pivot header, the mismatch branch clears the import ledger
// and forces full sync but leaves the rejected trie live. The live trie must
// stay at its pre-probe root.
func TestRun11_SnapRootMismatchDiscardsRebuiltTrie(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)

	addr := types.BytesToAddress([]byte{0x72})
	acc := &state.Account{Nonce: 1, Balance: big.NewInt(7)}
	data := acc.Encode()

	hdr := r111bHeaderAt(10)
	hdr.StateRoot = types.Hash{0xDE, 0xAD, 0xBE, 0xEF}

	p.s.mu.Lock()
	p.s.blockValidator = core.NewBlockValidator(1333, 30000000)
	p.s.snapSyncing = true
	p.s.snapTargetBlock = 10
	p.s.snapTargetHeader = hdr
	p.s.snapAccounts = map[types.Address][]byte{addr: data}
	p.s.mu.Unlock()

	preRoot := p.sdb.Root()
	p.s.completeSnapSync()

	if got := p.sdb.Root(); got != preRoot {
		t.Fatalf("live state trie root = %x after a rejected root verification, want pre-probe root %x", got[:8], preRoot[:8])
	}
	if atomic.LoadInt32(&p.s.fullSyncMode) != 1 {
		t.Fatal("root mismatch must force full sync")
	}
	p.s.mu.RLock()
	completed := p.s.snapSyncCompleted
	p.s.mu.RUnlock()
	if completed {
		t.Fatal("a mismatching snap state root must not complete the session")
	}
}
