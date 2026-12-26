package discover

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p/enode"
)

// R25: stale ENR-less candidates expire and a full quarantine pool evicts the
// oldest entry instead of failing closed forever.
func TestR25_UnverifiedPoolExpiresAndEvictsOldest(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	table.mu.Lock()
	for i := 0; i < maxUnverifiedCandidates; i++ {
		id := enode.ID{0x20, byte(i >> 8), byte(i)}
		ip := validIPv4(0x5000 + i)
		table.unverified[id] = &unverifiedCandidate{
			node:  enode.NewNode(id, ip, 31000+i, 31000+i),
			added: time.Now().Add(-time.Hour),
		}
	}
	table.mu.Unlock()

	newID := enode.ID{0x99, 0x01}
	newNode := enode.NewNode(newID, validIPv4(0x6000), 32000, 32000)
	if err := table.AddNode(newNode); err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	table.mu.RLock()
	_, admitted := table.unverified[newID]
	l := len(table.unverified)
	table.mu.RUnlock()
	if !admitted {
		t.Fatal("expired candidates were not pruned; new candidate rejected")
	}
	if l > maxUnverifiedCandidates {
		t.Fatalf("pool grew beyond cap: %d > %d", l, maxUnverifiedCandidates)
	}
}
