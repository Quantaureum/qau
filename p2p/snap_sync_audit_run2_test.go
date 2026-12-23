// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/binary"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestAuditRun2SnapStorageDecodeRejectsImpossiblePreallocCount(t *testing.T) {
	resp := &SnapStorageResponse{
		BlockHeight: 1,
		AccountHash: types.Hash{1},
	}
	data := EncodeSnapStorageResponse(resp)
	if len(data) != 45 {
		t.Fatalf("fixture length = %d, want 45", len(data))
	}
	// Claim 5000 entries (~320KB) inside a 45-byte frame.
	binary.BigEndian.PutUint32(data[41:45], 5000)
	if _, err := DecodeSnapStorageResponse(data); err == nil {
		t.Fatal("impossible storage entry count was accepted")
	}
}
