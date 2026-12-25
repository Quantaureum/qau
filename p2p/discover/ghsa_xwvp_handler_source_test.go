package discover

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestGHSAXwvpPongAndNeighborsVerifySourceBeforeCallback(t *testing.T) {
	expected := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 30303}
	wrong := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 11), Port: 30303}
	const reqID = uint32(0x12345678)

	for _, tc := range []struct {
		name string
		call func(*UDPTransport)
	}{
		{
			name: "pong",
			call: func(tr *UDPTransport) {
				payload := make([]byte, 4+32)
				binary.BigEndian.PutUint32(payload[:4], reqID)
				tr.handlePong(wrong, payload)
			},
		},
		{
			name: "neighbors",
			call: func(tr *UDPTransport) {
				payload := make([]byte, 4)
				binary.BigEndian.PutUint32(payload[:4], reqID)
				tr.handleNeighbors(wrong, payload)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &UDPTransport{
				pending:       make(map[uint32]*pendingRequest),
				verifiedPeers: make(map[string]time.Time),
			}
			called := false
			tr.pending[reqID] = &pendingRequest{
				expectedAddr: expected,
				deadline:     time.Now().Add(time.Minute),
				callback:     func(any, error) { called = true },
			}
			tc.call(tr)
			if called {
				t.Fatal("callback invoked for a response from an unexpected source address")
			}
			tr.pendingMu.Lock()
			_, stillPending := tr.pending[reqID]
			tr.pendingMu.Unlock()
			if !stillPending {
				t.Fatal("pending request was consumed despite source-address mismatch")
			}
		})
	}
}
