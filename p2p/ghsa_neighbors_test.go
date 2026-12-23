// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p/discover"
	"github.com/quantaureum/qau/p2p/enode"
)

func TestGHSA_NeighborsRequiresPendingFindNode(t *testing.T) {
	table, err := discover.NewTable(&discover.Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	h := &Host{
		config:        &Config{},
		discoverTable: table,
	}

	if h.consumePendingFindNode("peer-1") {
		t.Fatal("unexpected pending FindNode before any request was sent")
	}
	h.recordPendingFindNode("peer-1")
	if !h.consumePendingFindNode("peer-1") {
		t.Fatal("pending FindNode was not recognized")
	}
	if h.consumePendingFindNode("peer-1") {
		t.Fatal("pending FindNode was accepted twice (one response per request expected)")
	}

	// Expired request must not authorize a response.
	h.pendingFindNode["peer-2"] = time.Now().Add(-2 * pendingFindNodeTTL)
	if h.consumePendingFindNode("peer-2") {
		t.Fatal("expired FindNode request authorized a Neighbors response")
	}
}

func TestGHSA_NeighborsHandlerDropsUnsolicitedAndCannotRepoint(t *testing.T) {
	table, err := discover.NewTable(&discover.Config{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer table.Close()

	honestID := enode.ID{0xAA, 0xBB}
	if err := table.AddEndpointVerifiedNode(enode.NewNode(honestID, net.IPv4(198, 51, 100, 8), 30303, 30303)); err != nil {
		t.Fatalf("seed honest node: %v", err)
	}

	h := &Host{
		config:        &Config{},
		discoverTable: table,
	}

	// Neighbors payload: count=1, honest ID, attacker IP/port.
	payload := make([]byte, 2+38)
	binary.BigEndian.PutUint16(payload[:2], 1)
	copy(payload[2:34], honestID[:])
	copy(payload[34:38], net.IPv4(203, 0, 113, 9).To4())
	binary.BigEndian.PutUint16(payload[38:40], 30304)
	msg := &Message{Type: MsgTypeNeighbors, From: PeerID("peer-1"), Payload: payload}

	// Unsolicited message is ignored.
	h.handleNeighbors(msg)
	got := table.FindClosest(honestID, 1)
	if len(got) != 1 || !got[0].IP().Equal(net.IPv4(198, 51, 100, 8)) || got[0].TCP() != 30303 {
		t.Fatalf("unsolicited Neighbors changed discovery table: %+v", got)
	}

	// Even with an outstanding FindNode request, a bare unsigned neighbor
	// cannot repoint an existing ID.
	h.recordPendingFindNode("peer-1")
	h.handleNeighbors(msg)
	got = table.FindClosest(honestID, 1)
	if len(got) != 1 || !got[0].IP().Equal(net.IPv4(198, 51, 100, 8)) || got[0].TCP() != 30303 {
		t.Fatalf("pending Neighbors repointed existing node: %+v", got)
	}
}
