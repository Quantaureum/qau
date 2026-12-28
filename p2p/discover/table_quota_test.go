// Quantaureum Node source, version 1.0.0.
package discover

import (
	"errors"
	"net"
	"testing"

	"github.com/quantaureum/qau/p2p/enode"
)

func TestDuplicateAddDoesNotDrainIPQuota(t *testing.T) {
	table, err := NewTable(&Config{SkipIDValidation: true})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	ip := net.ParseIP("203.0.113.10")
	node := enode.NewNode(enode.ID{0x01}, ip, 9000, 9000)
	for i := 0; i < 20; i++ {
		if err := table.AddNode(node); err != nil {
			t.Fatalf("refresh %d rejected: %v", i, err)
		}
	}
	// MaxConnectionsPerIP is 3; the remaining two slots must still be open.
	for i := 1; i <= 2; i++ {
		id := enode.ID{0x01, byte(i)}
		if err := table.AddNode(enode.NewNode(id, ip, 9000+i, 9000+i)); err != nil {
			t.Fatalf("distinct node %d rejected: %v", i, err)
		}
	}
	extra := enode.NewNode(enode.ID{0x02, 0x09}, ip, 9009, 9009)
	if err := table.AddNode(extra); !errors.Is(err, ErrTooManyConnectionsFromIP) {
		t.Fatalf("expected ErrTooManyConnectionsFromIP, got %v", err)
	}
}

// TestENRLessNodeStaysQuarantinedAfterEndpointProof verifies that endpoint
// proof alone never promotes an ENR-less node: the ID is unauthenticated and
// has no proof-of-work tie, so it must stay out of routing buckets.
func TestENRLessNodeStaysQuarantinedAfterEndpointProof(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	node := enode.NewNode(enode.ID{0x42}, net.ParseIP("8.8.8.8"), 30303, 30303)
	if err := table.AddNode(node); err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	if table.Len() != 0 {
		t.Fatalf("ENR-less node must not enter buckets, got Len=%d", table.Len())
	}
	if got := table.FindClosest(node.ID(), 10); len(got) != 0 {
		t.Fatalf("unverified node must not be returned by FindClosest, got %d", len(got))
	}
	if err := table.AddEndpointVerifiedNode(node); err != nil {
		t.Fatalf("AddEndpointVerifiedNode: %v", err)
	}
	if table.Len() != 0 {
		t.Fatalf("ENR-less node must stay quarantined after endpoint proof, got Len=%d", table.Len())
	}
}
