// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"testing"
	"time"
)

// The wire timestamp is part of the checksummed header, so modifying it must
// invalidate the message.
func TestDecodeMessageTimestampTamperRejected(t *testing.T) {
	encoded, err := EncodeMessage(MsgTypeBlock, []byte("payload"))
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	// Byte 8 lies inside the timestamp field [5:13].
	encoded[8] ^= 0x01
	if _, err := DecodeMessage(encoded); err != ErrInvalidChecksum {
		t.Fatalf("expected ErrInvalidChecksum for tampered timestamp, got %v", err)
	}
}

// DecodeMessage must surface the sender's wire timestamp (not local time), so
// replay validation compares what the sender actually signed.
func TestDecodeMessageUsesSenderTimestamp(t *testing.T) {
	before := time.Now().Add(-time.Second)
	encoded, err := EncodeMessage(MsgTypeBlock, []byte("payload"))
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	msg, err := DecodeMessage(encoded)
	if err != nil {
		t.Fatalf("DecodeMessage failed: %v", err)
	}
	if msg.Timestamp.Before(before) || msg.Timestamp.After(time.Now().Add(time.Second)) {
		t.Fatalf("timestamp %v not within encode window", msg.Timestamp)
	}
}

// A resend reusing the exact timestamp must still be REJECTED (dropped), but
// since R117-REPLAY-DUP-CLASSIFY it is classified as the benign duplicate
// class (ErrDuplicateMessage: dropped, no bad_message penalty) rather than
// ErrReplayedMessage — see p2p/r117_replay_duplicate_test.go. A strictly older
// timestamp remains ErrReplayedMessage.
func TestMessageValidatorRejectsEqualTimestampReplay(t *testing.T) {
	mv := NewMessageValidator()
	ts := time.Now()
	msg := &Message{Type: MsgTypeBlock, Payload: []byte("replay-payload"), Timestamp: ts}
	if err := mv.ValidateMessage(msg); err != nil {
		t.Fatalf("first delivery rejected: %v", err)
	}
	replay := &Message{Type: MsgTypeBlock, Payload: []byte("replay-payload"), Timestamp: ts}
	if err := mv.ValidateMessage(replay); err != ErrDuplicateMessage {
		t.Fatalf("equal-timestamp identical resend: got %v, want ErrDuplicateMessage", err)
	}
}
