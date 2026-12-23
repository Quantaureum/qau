// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"encoding/binary"
	"strings"
	"testing"
)

// R8-GHSA-xqjr-fgq2-8gwp regression test: proposerCount is bounded before any
// map allocation; an 8-byte payload claiming 0xFFFFFFFF must be rejected
// without attempting a multi-GB allocation.
func TestR8_CensusProposerCountBoundedBeforeAllocation(t *testing.T) {
	payload := make([]byte, 8)
	binary.BigEndian.PutUint32(payload[:4], 0xFFFFFFFF)
	_, _, err := DeserializeAttestationCensus(payload)
	if err == nil {
		t.Fatal("oversized proposerCount must be rejected")
	}
	if !strings.Contains(err.Error(), "proposer count") {
		t.Fatalf("unexpected error: %v", err)
	}

	payload = make([]byte, 8)
	binary.BigEndian.PutUint32(payload[:4], SlotsPerEpoch+1)
	if _, _, err := DeserializeAttestationCensus(payload); err == nil || !strings.Contains(err.Error(), "proposer count") {
		t.Fatalf("proposerCount > SlotsPerEpoch must be rejected, got %v", err)
	}

	// Small truncated count still reports truncation (regression).
	payload = make([]byte, 8)
	binary.BigEndian.PutUint32(payload[:4], 5)
	if _, _, err := DeserializeAttestationCensus(payload); err == nil {
		t.Fatal("truncated proposer table must be rejected")
	}

	// Maximum legitimate table (one proposer per slot in the epoch) round-trips.
	proposers := make(map[uint64]int, SlotsPerEpoch)
	for s := uint64(0); s < SlotsPerEpoch; s++ {
		proposers[s] = int(s % 3)
	}
	data := SerializeAttestationCensus(nil, proposers)
	atts, gotProp, err := DeserializeAttestationCensus(data)
	if err != nil {
		t.Fatalf("valid full proposer table rejected: %v", err)
	}
	if len(atts) != 0 || len(gotProp) != SlotsPerEpoch {
		t.Fatalf("round-trip mismatch: atts=%d proposers=%d", len(atts), len(gotProp))
	}
}
