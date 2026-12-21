// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"errors"
	"testing"
	"time"
)

// R119-STALE-TIMESTAMP-NONPENALTY regression tests (2026-12-21).
//
// A stalled peer drains its outbound queue late, so receivers see messages
// whose timestamp is outside the drift window. Those must be drop-only
// (sentinel error, NO bad_message violation) — otherwise honest peers
// escalate to perm_ban IP+/24 blacklists (in a production fleet incident,
// peers perm-banned a stalled validator for "timestamp too old" messages).

func TestR119_StaleTimestampClassifiedDropOnly(t *testing.T) {
	mv := NewMessageValidator()
	msg := &Message{
		Type:      MsgTypeBlock,
		Payload:   []byte("stale-block-payload"),
		Timestamp: time.Now().Add(-2 * time.Minute),
	}
	err := mv.ValidateMessage(msg)
	if !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("stale timestamp: got %v, want ErrStaleTimestamp", err)
	}
	if errors.Is(err, ErrReplayedMessage) || errors.Is(err, ErrDuplicateMessage) {
		t.Fatalf("stale timestamp must not be classified as replay/duplicate: %v", err)
	}
}

func TestR119_FutureTimestampClassifiedDropOnly(t *testing.T) {
	mv := NewMessageValidator()
	msg := &Message{
		Type:      MsgTypeBlock,
		Payload:   []byte("future-block-payload"),
		Timestamp: time.Now().Add(2 * time.Minute),
	}
	err := mv.ValidateMessage(msg)
	if !errors.Is(err, ErrFutureTimestamp) {
		t.Fatalf("future timestamp: got %v, want ErrFutureTimestamp", err)
	}
}

func TestR119_TimestampWindowDoesNotPenalizePeer(t *testing.T) {
	h := &Host{penaltyManager: DefaultPenaltyConfig()}
	peer := PeerID("stalled-honest-peer")
	const ip = "203.0.113.9"

	staleErr := &Message{Type: MsgTypeBlock, Payload: []byte("x"), Timestamp: time.Now().Add(-2 * time.Minute)}
	err := NewMessageValidator().ValidateMessage(staleErr)
	if !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("setup: got %v, want ErrStaleTimestamp", err)
	}
	for i := 0; i < 100; i++ {
		if h.handleMalformedMessageWithIP(peer, ip, err) {
			t.Fatalf("iteration %d: stale timestamp must not be a protocol violation", i)
		}
	}
	if got := h.penaltyManager.GetScore(peer); got != 0 {
		t.Fatalf("penalty score after 100 stale messages = %d, want 0", got)
	}
	if lvl := h.penaltyManager.GetLevel(peer); lvl >= PenaltyTempBan {
		t.Fatalf("penalty level after stale messages = %v, must not ban", lvl)
	}

	// Control: a real malformed-message error still records a violation.
	if !h.handleMalformedMessageWithIP(PeerID("bad-peer"), "203.0.113.10", errors.New("invalid message format")) {
		t.Fatalf("genuine malformed message must still be reported as a violation")
	}
	if got := h.penaltyManager.GetScore(PeerID("bad-peer")); got != 1 {
		t.Fatalf("genuine violation score = %d, want 1", got)
	}
}
