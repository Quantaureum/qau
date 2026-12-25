package p2p

import (
	"encoding/binary"
	"testing"
)

// TestRun11TxHashResponseByteCap verifies that a TxHashRequest cannot make
// the node build a multi-MB TxHashResponse. The response must stay within a
// fixed per-message byte budget regardless of how many requested hashes hit.
func TestRun11TxHashResponseByteCap(t *testing.T) {
	const capBytes = 1 << 20
	m := &CompactTxManager{txLookup: make(map[string][]byte)}

	req := &TxHashRequest{}
	txData := make([]byte, 50*1024)
	for i := 0; i < 200; i++ {
		h := make([]byte, 32)
		binary.BigEndian.PutUint32(h[:4], uint32(i))
		m.txLookup[string(h)] = txData
		req.Hashes = append(req.Hashes, h)
	}

	resp := m.HandleTxHashRequest(req)
	if resp == nil {
		t.Fatal("expected a non-nil response for known hashes")
	}
	encoded := EncodeTxHashResponse(resp)
	if len(encoded) > capBytes {
		t.Fatalf("TxHashResponse encoded size %d exceeds per-message cap %d", len(encoded), capBytes)
	}
}
