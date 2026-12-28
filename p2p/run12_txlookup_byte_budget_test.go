package p2p

import (
	"encoding/binary"
	"testing"
	"time"
)

// TestRun12TxLookupByteBudget verifies that 1MB tx responses cannot grow
// txLookup beyond the retained-byte budget. Before the run-12 fix only the
// entry count was capped (50000), allowing ~50GB to be retained.
func TestRun12TxLookupByteBudget(t *testing.T) {
	const (
		entryBytes = 1 << 20
		budget     = 64 << 20
	)
	m := &CompactTxManager{
		txLookup:          make(map[string][]byte),
		maxLookup:         50000,
		pendingMissing:    make(map[string]time.Time),
		maxPendingMissing: 100000,
		requestTimeout:    5 * time.Second,
	}

	txData := make([]byte, entryBytes)
	// Store enough 1MB responses to exceed the byte budget.
	for i := 0; i < 80; i++ {
		txData[0] = byte(i)
		txData[1] = byte(i >> 8)
		hash := HashData(txData)
		m.HandleTxHashAnnounce(&TxHashAnnounce{Hashes: [][]byte{hash}})
		accepted := m.HandleTxHashResponse(&TxHashResponse{Txs: [][]byte{txData}})
		if len(accepted) != 1 {
			t.Fatalf("iteration %d: expected response to be accepted, got %d", i, len(accepted))
		}
	}

	total := 0
	m.mu.RLock()
	for _, data := range m.txLookup {
		total += len(data)
	}
	m.mu.RUnlock()
	if total > budget {
		t.Fatalf("txLookup retained %d bytes, exceeds budget %d", total, budget)
	}
}

// TestRun12StoreTxRejectsOversizedEntry verifies that entries larger than the
// maximum legitimate tx size are not retained in txLookup.
func TestRun12StoreTxRejectsOversizedEntry(t *testing.T) {
	m := &CompactTxManager{
		txLookup:  make(map[string][]byte),
		maxLookup: 100,
	}
	oversized := make([]byte, (1<<20)+1)
	hash := make([]byte, 32)
	binary.BigEndian.PutUint32(hash[:4], 42)

	m.StoreTx(hash, oversized)
	if m.HasTx(hash) {
		t.Fatal("oversized tx entry was retained in txLookup")
	}
}
