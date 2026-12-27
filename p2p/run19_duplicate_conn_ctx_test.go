// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"context"
	"net"
	"strings"
	"testing"
)

// Regression test for p2p-host-duplicate-connection-context-leak
// (fresh-2026-12-16 run-19): a rejected duplicate inbound connection must
// cancel the child context created for the new peer and close its connection.
func TestRun19RejectDuplicatePeerCancelsChildContext(t *testing.T) {
	scorer := NewPeerScorer()
	defer scorer.Stop()

	parent, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	h := &Host{
		config:          &Config{MaxPeers: 10},
		id:              PeerID("0000"),
		sybilResistance: NewSybilResistance(),
		peerScorer:      scorer,
	}

	child, childCancel := context.WithCancel(parent)
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	peer := &Peer{
		ID:     PeerID("dup-peer"),
		Addr:   "127.0.0.1:40000",
		Conn:   serverConn,
		ctx:    child,
		cancel: childCancel,
	}

	err := h.rejectDuplicatePeer(peer)
	if err == nil || !strings.Contains(err.Error(), "duplicate connection") {
		t.Fatalf("rejectDuplicatePeer error = %v, want duplicate connection error", err)
	}
	select {
	case <-child.Done():
	default:
		t.Fatal("rejected duplicate peer's child context was not cancelled")
	}

	// The connection must be closed.
	buf := make([]byte, 1)
	if _, rerr := clientConn.Read(buf); rerr == nil {
		t.Fatal("rejected duplicate peer's connection was not closed")
	}
}
