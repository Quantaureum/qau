// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// Regression test for
// qau.p2p.host.readloop-allocates-before-per-type-size-limit
// (fresh-2026-12-16 run-20): the read loop must validate the declared payload
// length against the per-type limit BEFORE allocating/reading the payload.
func TestRun20ValidateRawHeaderPerTypeLimit(t *testing.T) {
	v := NewMessageValidator()

	hdr := make([]byte, MsgHeaderSize)
	hdr[0] = MsgTypePing
	binary.BigEndian.PutUint32(hdr[1:5], MaxPingPongMessageSize+1)
	if err := v.ValidateRawHeader(hdr); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized per-type header: err=%v, want ErrMessageTooLarge", err)
	}

	binary.BigEndian.PutUint32(hdr[1:5], 8)
	if err := v.ValidateRawHeader(hdr); err != nil {
		t.Fatalf("valid ping header rejected: %v", err)
	}

	hdr[0] = 250
	binary.BigEndian.PutUint32(hdr[1:5], 1)
	if err := v.ValidateRawHeader(hdr); !errors.Is(err, ErrInvalidMessageType) {
		t.Fatalf("unregistered type header: err=%v, want ErrInvalidMessageType", err)
	}
}

func TestRun20ReadLoopRejectsOversizedHeaderBeforePayloadRead(t *testing.T) {
	scorer := NewPeerScorer()
	pm := DefaultPenaltyConfig()
	h := &Host{
		config:           &Config{MaxPeers: 10},
		peers:            make(map[PeerID]*Peer),
		penaltyManager:   pm,
		peerScorer:       scorer,
		sybilResistance:  NewSybilResistance(),
		messageValidator: NewMessageValidator(),
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	peer := &Peer{
		ID:        PeerID("run20-peer"),
		Addr:      "127.0.0.1:45000",
		Conn:      serverConn,
		Direction: DirInbound,
		ctx:       ctx,
		cancel:    cancel,
		sendCh:    make(chan []byte, 1),
	}
	h.peers[peer.ID] = peer

	go h.readLoop(peer)

	// Header declares a 1 MiB payload for MsgTypePing (per-type limit 256 B,
	// still below the global 10 MiB MaxMsgSize). No payload bytes are sent.
	hdr := make([]byte, MsgHeaderSize)
	hdr[0] = MsgTypePing
	binary.BigEndian.PutUint32(hdr[1:5], 1<<20)
	binary.BigEndian.PutUint64(hdr[5:13], uint64(time.Now().UnixNano()))
	if _, err := clientConn.Write(hdr); err != nil {
		t.Fatalf("write header: %v", err)
	}

	select {
	case <-ctx.Done():
		// readLoop rejected the header and tore the peer down.
	case <-time.After(2 * time.Second):
		t.Fatal("readLoop waited for/allocated the declared 1MiB payload instead of rejecting the header")
	}

	// Let the deferred disconnect cleanup finish before stopping the scorer.
	time.Sleep(100 * time.Millisecond)
	scorer.Stop()
}
