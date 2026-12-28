// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/quantaureum/qau/p2p/discover"
	"github.com/quantaureum/qau/p2p/enode"
)

// Regression test: the TCP Neighbors handler must apply the same
// ValidateNodeID pre-filter as its UDP discovery sibling
// (p2p/discover/udp.go) BEFORE calling discoverTable.AddNode.
//
// Table.addNodeInternal charges DecreaseReputation(n.ID(), 10) whenever
// ValidateNodeID fails, so without the pre-filter a connected peer answering
// a pending FindNode could poison the discovery reputation of arbitrary
// honest node IDs by advertising fabricated (victimID, unroutable-IP) pairs,
// blocking their table admission until the reputation decay cycle restores
// them. The pre-filter drops invalid advertised nodes before they can reach
// the table, so no misattributed penalty is recorded.
func TestNeighborsTCPPrefilter_RejectsInvalidAdvertisedNodes(t *testing.T) {
	table, err := discover.NewTable(&discover.Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	h := &Host{
		config:        &Config{},
		discoverTable: table,
	}

	buildNeighborsPayload := func(id enode.ID, ip net.IP, port int) []byte {
		payload := make([]byte, 2+38)
		binary.BigEndian.PutUint16(payload[:2], 1)
		copy(payload[2:34], id[:])
		copy(payload[34:38], ip.To4())
		binary.BigEndian.PutUint16(payload[38:40], uint16(port)) // #nosec G115 -- test ports
		return payload
	}

	// Attack payload: an honest victim's node ID paired with an unroutable
	// (private) IP — a guaranteed ValidateNodeID failure.
	victimID := enode.ID{0xCC, 0x01}
	h.recordPendingFindNode("attacker")
	h.handleNeighbors(&Message{
		Type:    MsgTypeNeighbors,
		From:    PeerID("attacker"),
		Payload: buildNeighborsPayload(victimID, net.IPv4(10, 0, 0, 1), 9),
	})

	if rep := table.GetReputation(victimID); rep != 0 {
		t.Fatalf("victim reputation was charged via the TCP Neighbors path: got %d, want 0 (pre-filter must drop invalid nodes before AddNode)", rep)
	}
	if _, err := table.GetNode(victimID); err == nil {
		t.Fatal("invalid advertised node was admitted to the routing table")
	}

	// Positive control: a routable advertised node must still flow to
	// AddNode without a penalty (ENR-less candidates are quarantined as
	// unverified pending endpoint proof, so the observable contract at this
	// layer is zero reputation impact — the pre-filter must not over-block).
	validID := enode.ID{0xDD, 0x01}
	h.recordPendingFindNode("attacker")
	h.handleNeighbors(&Message{
		Type:    MsgTypeNeighbors,
		From:    PeerID("attacker"),
		Payload: buildNeighborsPayload(validID, net.IPv4(192, 0, 2, 10), 30303),
	})
	if rep := table.GetReputation(validID); rep != 0 {
		t.Fatalf("valid advertised node was penalized: got %d, want 0 (pre-filter over-blocking)", rep)
	}
}
