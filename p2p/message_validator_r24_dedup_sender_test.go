package p2p

import (
	"testing"
	"time"
)

func TestR24_SealRequestDedupDoesNotPoisonOtherSender(t *testing.T) {
	v := NewMessageValidator()
	payload := make([]byte, 48)
	payload[0] = 0x7f
	first := &Message{Type: MsgTypeQTDSealRequest, Payload: payload, Timestamp: time.Now(), From: PeerID("attacker")}
	if err := v.ValidateMessage(first); err != nil {
		t.Fatalf("first message rejected: %v", err)
	}
	second := &Message{Type: MsgTypeQTDSealRequest, Payload: payload, Timestamp: time.Now(), From: PeerID("proposer")}
	if err := v.ValidateMessage(second); err != nil {
		t.Fatalf("legitimate sender blocked by attacker dedup: %v", err)
	}
}
