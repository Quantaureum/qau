// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/quantaureum/qau/p2p/discover"
	"github.com/quantaureum/qau/p2p/enode"
)

// TestRun03P2P_TCPNeighborsSubnetCap verifies the TCP Neighbors handler
// enforces the same per-/24 subnet diversity cap as the UDP discovery sibling:
// a single response may contribute at most maxNeighborsPerSubnet nodes from
// one subnet, even though the response carries more distinct nodes there.
func TestRun03P2P_TCPNeighborsSubnetCap(t *testing.T) {
	table, err := discover.NewTable(&discover.Config{SkipIDValidation: true})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	h := &Host{
		config:        &Config{},
		discoverTable: table,
	}

	// 8 distinct ENR-less nodes all inside one /24.
	const total = 8
	payload := make([]byte, 2+total*38)
	binary.BigEndian.PutUint16(payload[:2], total)
	for i := 0; i < total; i++ {
		var id enode.ID
		id[0] = 0xD0
		id[1] = byte(i + 1)
		off := 2 + i*38
		copy(payload[off:off+32], id[:])
		ip := net.IPv4(198, 51, 100, byte(i+1)).To4()
		copy(payload[off+32:off+36], ip)
		binary.BigEndian.PutUint16(payload[off+36:off+38], uint16(30000+i))
	}

	h.recordPendingFindNode("attacker")
	h.handleNeighbors(&Message{Type: MsgTypeNeighbors, From: PeerID("attacker"), Payload: payload})

	// The subnet cap must limit how many nodes are handed to AddNode: 4 per
	// /24 per response.
	admitted := table.Len()
	if admitted > maxNeighborsPerSubnet {
		t.Fatalf("TCP Neighbors admitted %d nodes from a single /24 in one response, cap is %d", admitted, maxNeighborsPerSubnet)
	}
	if admitted == 0 {
		t.Fatal("subnet cap dropped all nodes (over-blocking): expected up to the cap to pass")
	}
}
