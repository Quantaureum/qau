// Quantaureum Node source, version 1.0.0.
package discover

import (
	"net"
	"testing"

	"github.com/quantaureum/qau/p2p/enode"
)

func TestGHSA_NeighborsCannotRepointExistingEndpoint(t *testing.T) {
	table, err := NewTable(&Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	honestID := enode.ID{0x11, 0x22}
	honest := enode.NewNode(honestID, net.IPv4(198, 51, 100, 8), 30303, 30303)
	if err := table.AddEndpointVerifiedNode(honest); err != nil {
		t.Fatalf("seed honest node: %v", err)
	}

	poison := enode.NewNode(honestID, net.IPv4(203, 0, 113, 9), 30304, 30304)
	if err := table.AddNode(poison); err != nil {
		t.Fatalf("AddNode poison returned error: %v", err)
	}

	got := table.FindClosest(honestID, 1)
	if len(got) != 1 {
		t.Fatalf("FindClosest returned %d nodes, want 1", len(got))
	}
	if !got[0].IP().Equal(net.IPv4(198, 51, 100, 8)) || got[0].TCP() != 30303 {
		t.Fatalf("existing node endpoint was repointed to %s:%d", got[0].IP(), got[0].TCP())
	}

	// Same-endpoint refresh remains accepted.
	same := enode.NewNode(honestID, net.IPv4(198, 51, 100, 8), 30303, 30303)
	if err := table.AddNode(same); err != nil {
		t.Fatalf("same-endpoint refresh rejected: %v", err)
	}
	got = table.FindClosest(honestID, 1)
	if len(got) != 1 || !got[0].IP().Equal(net.IPv4(198, 51, 100, 8)) || got[0].TCP() != 30303 {
		t.Fatalf("same-endpoint refresh corrupted entry: %+v", got)
	}
}
