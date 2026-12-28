// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/binary"
	"testing"
)

// Regression test for
// qau.p2p.das-sample-response-pending-channel-unauthenticated-sender
// (fresh-2026-12-16 run-06): a DASSampleResp from any peer other than the
// requested responder must not fill the cap-1 pending channel, otherwise a
// forged frame pre-empts the legitimate response.
func TestRun06_DASResponseWrongSenderDoesNotFillPendingChannel(t *testing.T) {
	cfg := &Config{
		ListenAddr:   "127.0.0.1:0",
		MaxPeers:     10,
		TrustedPeers: []string{},
		DevMode:      true,
	}
	host, err := NewHost(cfg)
	if err != nil {
		t.Fatalf("NewHost failed: %v", err)
	}
	defer host.Stop()

	const requestID uint64 = 7
	expected := PeerID("peer-good")
	pendingCh := host.RegisterDASResponseChannel(requestID, expected)
	defer host.UnregisterDASResponseChannel(requestID)

	forged := &Message{Type: MsgTypeDASSampleResp, From: PeerID("peer-evil"), Payload: make([]byte, 108)}
	binary.BigEndian.PutUint64(forged.Payload[0:8], requestID)
	host.handleDASProtocol(forged)

	select {
	case msg := <-pendingCh:
		t.Fatalf("forged response from %s filled the pending channel", msg.From)
	default:
	}

	genuine := &Message{Type: MsgTypeDASSampleResp, From: expected, Payload: make([]byte, 108)}
	binary.BigEndian.PutUint64(genuine.Payload[0:8], requestID)
	host.handleDASProtocol(genuine)

	select {
	case msg := <-pendingCh:
		if msg.From != expected {
			t.Fatalf("expected response from %s, got %s", expected, msg.From)
		}
	default:
		t.Fatal("legitimate response was not delivered to the pending channel")
	}
}
