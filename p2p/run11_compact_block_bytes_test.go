package p2p

import (
	"encoding/binary"
	"testing"
)

// TestRun11CompactBlockPendingByteBudget verifies that the pending compact
// block cache enforces a total retained-bytes budget, not just an entry
// count. Without it, one peer can pin hundreds of MB of heap with large
// unique headers.
func TestRun11CompactBlockPendingByteBudget(t *testing.T) {
	const budget = 64 << 20
	m := NewCompactBlockManager(nil, nil)

	header := make([]byte, 1<<20)
	for i := 0; i < 80; i++ {
		binary.BigEndian.PutUint32(header[:4], uint32(i))
		blockHash := HashData(header)
		cb := &CompactBlockMsg{
			Header:    header,
			TxHashes:  [][]byte{make([]byte, 32)},
			BlockHash: blockHash,
		}
		missing, _ := m.HandleCompactBlock(cb)
		if len(missing) != 1 {
			t.Fatalf("iteration %d: expected 1 missing hash, got %d", i, len(missing))
		}
	}

	var retained int
	m.mu.RLock()
	for key := range m.pending {
		cb := m.pending[key]
		retained += len(cb.Header) + len(cb.TxHashes)*32 + len(cb.BlockHash)
	}
	m.mu.RUnlock()

	if retained > budget {
		t.Fatalf("pending compact block cache retained %d bytes, exceeds budget %d", retained, budget)
	}
}
