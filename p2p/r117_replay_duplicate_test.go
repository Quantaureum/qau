// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"testing"
	"time"
)

// R117-REPLAY-DUP-CLASSIFY (2026-12-21): a byte-identical resend carrying the
// SAME timestamp is a duplicate/retransmission (e.g. the same ReceiptResp
// answering a repeated request) — it must be classified ErrDuplicateMessage
// (dropped silently, no bad_message penalty), not ErrReplayedMessage. Only a
// strictly older timestamp stays a replay. In a production fleet incident,
// repeated identical responses were classified as replays and escalated to
// perm_ban blacklists that partitioned the validator fleet.
func TestR117_EqualTimestampIdenticalIsDuplicateNotReplay(t *testing.T) {
	mv := NewMessageValidator()
	ts := time.Now()
	first := &Message{Type: MsgTypeReceiptResp, Payload: []byte("same-receipt-resp"), Timestamp: ts}
	if err := mv.ValidateMessage(first); err != nil {
		t.Fatalf("first delivery rejected: %v", err)
	}
	dup := &Message{Type: MsgTypeReceiptResp, Payload: []byte("same-receipt-resp"), Timestamp: ts}
	if err := mv.ValidateMessage(dup); err != ErrDuplicateMessage {
		t.Fatalf("equal-timestamp identical resend: got %v, want ErrDuplicateMessage", err)
	}
}

func TestR117_StrictlyOlderTimestampIsReplay(t *testing.T) {
	mv := NewMessageValidator()
	now := time.Now()
	fresh := &Message{Type: MsgTypeReceiptResp, Payload: []byte("receipt-resp-2"), Timestamp: now}
	if err := mv.ValidateMessage(fresh); err != nil {
		t.Fatalf("first delivery rejected: %v", err)
	}
	older := &Message{Type: MsgTypeReceiptResp, Payload: []byte("receipt-resp-2"), Timestamp: now.Add(-time.Second)}
	if err := mv.ValidateMessage(older); err != ErrReplayedMessage {
		t.Fatalf("strictly older timestamp resend: got %v, want ErrReplayedMessage", err)
	}
}
