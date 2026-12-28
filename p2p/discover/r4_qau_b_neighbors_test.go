// Quantaureum Node source, version 1.0.0.
package discover

import (
	"encoding/binary"
	"net"

	"github.com/quantaureum/qau/p2p/enode"
	"testing"
)

func buildNeighborsPayload(reqID uint32, entries []struct {
	id   [32]byte
	ip   net.IP
	port uint16
}) []byte {
	buf := make([]byte, 4+2+38*len(entries))
	binary.BigEndian.PutUint32(buf[:4], reqID)
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(entries)))
	off := 6
	for _, e := range entries {
		copy(buf[off:off+32], e.id[:])
		ip4 := e.ip.To4()
		copy(buf[off+32:off+36], ip4)
		binary.BigEndian.PutUint16(buf[off+36:off+38], e.port)
		off += 38
	}
	return buf
}

// TestR4QauB_NeighborsCallbackFiltersInvalidEntries verifies that NEIGHBORS
// entries pointing at loopback/private endpoints are not handed to the pending
// lookup callback as FINDNODE targets.
func TestR4QauB_NeighborsCallbackFiltersInvalidEntries(t *testing.T) {
	tr := &UDPTransport{
		pending: make(map[uint32]*pendingRequest),
	}
	reqID := uint32(4242)
	from := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 30303}

	var got []*enode.Node
	callbackCalled := false
	tr.pending[reqID] = &pendingRequest{
		expectedAddr: from,
		callback: func(result any, err error) {
			callbackCalled = true
			nodes, _ := result.([]*enode.Node)
			got = nodes
		},
	}

	var zeroID [32]byte
	zeroID[0] = 0xAA
	payload := buildNeighborsPayload(reqID, []struct {
		id   [32]byte
		ip   net.IP
		port uint16
	}{
		{id: zeroID, ip: net.IPv4(127, 0, 0, 1), port: 30303},
	})

	tr.handleNeighbors(from, payload)

	if !callbackCalled {
		t.Fatal("expected callback to be invoked for in-flight request")
	}
	if len(got) != 0 {
		t.Fatalf("callback received %d unvalidated neighbor entries; want 0", len(got))
	}
}

// TestR4QauB_NeighborsCallbackRejectsUnexpectedSource verifies that a
// NEIGHBORS response from an address other than the queried one is not
// delivered to the pending lookup callback.
func TestR4QauB_NeighborsCallbackRejectsUnexpectedSource(t *testing.T) {
	tr := &UDPTransport{
		pending: make(map[uint32]*pendingRequest),
	}
	reqID := uint32(4243)
	expected := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 30303}
	spoofed := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 30303}

	callbackCalled := false
	tr.pending[reqID] = &pendingRequest{
		expectedAddr: expected,
		callback: func(result any, err error) {
			callbackCalled = true
		},
	}

	var id [32]byte
	id[0] = 0xBB
	payload := buildNeighborsPayload(reqID, []struct {
		id   [32]byte
		ip   net.IP
		port uint16
	}{
		{id: id, ip: net.IPv4(193, 0, 2, 10), port: 30303},
	})

	tr.handleNeighbors(spoofed, payload)

	if callbackCalled {
		t.Fatal("callback invoked for NEIGHBORS from unexpected source address")
	}
}
