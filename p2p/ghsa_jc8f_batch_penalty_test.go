// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// newGHSAJC8FTestHost builds a minimal Host wired the same way NewHost is
// (GHSA-jc8f-99c9-mhvr regression tests). Only the fields touched by the
// batch handler, the transaction handler, and the penalty manager are
// initialized: handleBaseProtocol's batch case re-attributes sub-messages to
// msg.From, validates them through messageValidator, routes valid ones via
// protocolRegistry, and records penalties in penaltyManager.
func newGHSAJC8FTestHost() *Host {
	h := &Host{
		config:           &Config{},
		peers:            make(map[PeerID]*Peer),
		txCh:             make(chan []byte, 4096),
		txRateLimiter:    NewRateLimiter(defaultMaxPerPeerTxsPerSec, time.Second),
		penaltyManager:   DefaultPenaltyConfig(),
		messageValidator: NewMessageValidator(),
		protocolRegistry: NewProtocolRegistry(),
	}
	h.registerProtocols()
	return h
}

// buildGHSAJC8FBatch encodes a MsgTypeBatch payload carrying the given
// sub-messages, mirroring what a peer sends on the wire.
func buildGHSAJC8FBatch(t *testing.T, subs []*Message) []byte {
	t.Helper()
	payload, err := EncodeBatchMessage(&BatchMessage{Messages: subs})
	if err != nil {
		t.Fatalf("EncodeBatchMessage failed: %v", err)
	}
	return payload
}

// TestGHSAJC8F_SinglePoisonedBatchCapsPenalty verifies requirement 2: one
// 1000-sub-message batch of malformed transactions must not jump a relay
// straight to PermBan. Before the fix every invalid sub-message recorded a
// full BadMessage violation (1000 >= PermBan threshold 60); after the fix
// at most one violation is recorded per batch.
func TestGHSAJC8F_SinglePoisonedBatchCapsPenalty(t *testing.T) {
	h := newGHSAJC8FTestHost()
	relay := PeerID("relay-peer")

	subs := make([]*Message, MaxBatchMessages)
	for i := range subs {
		subs[i] = &Message{Type: MsgTypeTransaction, Payload: []byte{}}
	}
	msg := &Message{Type: MsgTypeBatch, From: relay, Payload: buildGHSAJC8FBatch(t, subs)}
	if err := h.handleBaseProtocol(msg); err != nil {
		t.Fatalf("handleBaseProtocol(batch) returned error: %v", err)
	}

	if got := h.penaltyManager.GetScore(relay); got != 1 {
		t.Fatalf("penalty score after one poisoned 1000-sub-message batch = %d, want 1 (capped per batch)", got)
	}
	if lvl := h.penaltyManager.GetLevel(relay); lvl != PenaltyWarning {
		t.Fatalf("penalty level after one poisoned batch = %v, want PenaltyWarning (no ban from a single batch)", lvl)
	}
}

// TestGHSAJC8F_PerSourceBucketing verifies requirements 1 and 4: sub-message
// penalties and validation budget must be attributed per source, so a flood
// relayed through one peer neither poisons another peer's budget nor bans
// anyone via a single batch.
func TestGHSAJC8F_PerSourceBucketing(t *testing.T) {
	h := newGHSAJC8FTestHost()
	flooder := PeerID("flooder-relay")
	honest := PeerID("honest-relay")

	for round := 0; round < 2; round++ {
		subs := make([]*Message, MaxBatchMessages)
		for i := range subs {
			subs[i] = &Message{Type: MsgTypeTransaction, Payload: []byte{}}
		}
		msg := &Message{Type: MsgTypeBatch, From: flooder, Payload: buildGHSAJC8FBatch(t, subs)}
		if err := h.handleBaseProtocol(msg); err != nil {
			t.Fatalf("handleBaseProtocol(batch round %d) returned error: %v", round, err)
		}
	}

	// Rate-limit exhaustion inside a batch is drop-only (no penalty), so the
	// flooder accrues at most one capped violation per batch.
	if got := h.penaltyManager.GetScore(flooder); got > maxPenaltyViolationsPerBatch*2 {
		t.Fatalf("flooder penalty score = %d, want <= %d (one capped violation per batch)", got, maxPenaltyViolationsPerBatch*2)
	}
	if lvl := h.penaltyManager.GetLevel(flooder); lvl >= PenaltyTempBan {
		t.Fatalf("flooder penalty level = %v, want below TempBan from rate-limit drops", lvl)
	}

	// The honest relay must be untouched: its per-source bucket is fresh, so
	// a valid transaction inside a batch is validated, forwarded to txCh,
	// and never penalized — even though the flooder just exhausted its own
	// bucket and (pre-fix) the shared empty-From bucket.
	validTx := make([]byte, 64)
	for i := range validTx {
		validTx[i] = 0xAB
	}
	batch := &Message{
		Type: MsgTypeBatch,
		From: honest,
		Payload: buildGHSAJC8FBatch(t, []*Message{
			{Type: MsgTypeTransaction, Payload: validTx},
		}),
	}
	if err := h.handleBaseProtocol(batch); err != nil {
		t.Fatalf("handleBaseProtocol(honest batch) returned error: %v", err)
	}

	if got := h.penaltyManager.GetScore(honest); got != 0 {
		t.Fatalf("honest relay penalty score = %d, want 0 (per-source attribution)", got)
	}
	select {
	case got := <-h.txCh:
		if !bytes.Equal(got, validTx) {
			t.Fatalf("forwarded tx payload mismatch: got %d bytes, want the original 64", len(got))
		}
	default:
		t.Fatalf("valid tx from honest relay was not forwarded to txCh")
	}
}

// TestGHSAJC8F_DuplicateExemptionKept verifies requirement 5: duplicated
// sub-messages inside a batch (normal fanout) must stay exempt from
// penalties — the duplicate is dropped but no violation is recorded.
func TestGHSAJC8F_DuplicateExemptionKept(t *testing.T) {
	h := newGHSAJC8FTestHost()
	relay := PeerID("relay-peer")

	payload := make([]byte, 32)
	for i := range payload {
		payload[i] = byte(i)
	}
	batch := &Message{
		Type: MsgTypeBatch,
		From: relay,
		Payload: buildGHSAJC8FBatch(t, []*Message{
			{Type: MsgTypeTransaction, Payload: payload},
			{Type: MsgTypeTransaction, Payload: payload}, // same content re-sent
		}),
	}
	if err := h.handleBaseProtocol(batch); err != nil {
		t.Fatalf("handleBaseProtocol(batch) returned error: %v", err)
	}

	if got := h.penaltyManager.GetScore(relay); got != 0 {
		t.Fatalf("relay penalty score after in-batch duplicate = %d, want 0 (duplicates exempt)", got)
	}
	if n := len(h.txCh); n != 1 {
		t.Fatalf("txCh length = %d, want 1 (first copy forwarded, duplicate dropped)", n)
	}
}

// TestGHSAJC8F_MultiBatchAttackerStillEscalates verifies requirement 6: the
// per-batch cap must not blunt defenses against a directly malicious sender.
// Ten consecutive single-malformed-sub-message batches accumulate one
// violation each and cross the TempBan threshold (10).
func TestGHSAJC8F_MultiBatchAttackerStillEscalates(t *testing.T) {
	h := newGHSAJC8FTestHost()
	attacker := PeerID("direct-attacker")

	for i := 0; i < 10; i++ {
		batch := &Message{
			Type: MsgTypeBatch,
			From: attacker,
			Payload: buildGHSAJC8FBatch(t, []*Message{
				{Type: MsgTypeTransaction, Payload: []byte{}},
			}),
		}
		if err := h.handleBaseProtocol(batch); err != nil {
			t.Fatalf("handleBaseProtocol(batch %d) returned error: %v", i, err)
		}
	}

	if got := h.penaltyManager.GetScore(attacker); got != 10 {
		t.Fatalf("attacker penalty score after 10 poisoned batches = %d, want 10", got)
	}
	if lvl := h.penaltyManager.GetLevel(attacker); lvl != PenaltyTempBan {
		t.Fatalf("attacker penalty level = %v, want PenaltyTempBan", lvl)
	}
}

// TestGHSAJC8F_BatchRelayedTxOverflowDropOnly verifies requirement 4 on the
// transaction fast path: when a batch relays more txs per second than the
// per-peer limit allows, the excess is dropped WITHOUT recording a violation
// on the forwarding relay, while valid txs still reach txCh.
func TestGHSAJC8F_BatchRelayedTxOverflowDropOnly(t *testing.T) {
	h := newGHSAJC8FTestHost()
	relay := PeerID("busy-relay")

	for b := 0; b < 3; b++ {
		subs := make([]*Message, defaultMaxPerPeerTxsPerSec+1)
		for i := range subs {
			p := make([]byte, 16)
			binary.BigEndian.PutUint64(p[:8], uint64(b))
			binary.BigEndian.PutUint64(p[8:], uint64(i))
			subs[i] = &Message{Type: MsgTypeTransaction, Payload: p}
		}
		msg := &Message{Type: MsgTypeBatch, From: relay, Payload: buildGHSAJC8FBatch(t, subs)}
		if err := h.handleBaseProtocol(msg); err != nil {
			t.Fatalf("handleBaseProtocol(batch %d) returned error: %v", b, err)
		}
	}

	if got := h.penaltyManager.GetScore(relay); got != 0 {
		t.Fatalf("relay penalty score = %d, want 0 (batch-relayed overflow is drop-only)", got)
	}
	if lvl := h.penaltyManager.GetLevel(relay); lvl != PenaltyWarning {
		t.Fatalf("relay penalty level = %v, want PenaltyWarning", lvl)
	}
	if n := len(h.txCh); n < defaultMaxPerPeerTxsPerSec {
		t.Fatalf("txCh length = %d, want >= %d (valid txs still forwarded up to the limit)", n, defaultMaxPerPeerTxsPerSec)
	}
}

// TestGHSAJC8F_DirectTxRateLimitStillPenalizes is the contrast case for
// TestGHSAJC8F_BatchRelayedTxOverflowDropOnly: a peer sending the same tx
// volume DIRECTLY owns every dropped tx, so the escalation path must still
// record violations (from the 3rd violation within the window onward the
// peer is fined and disconnected). ViolationRateLimit weighs 2 per
// escalation, so at least one escalation yields score >= 2.
func TestGHSAJC8F_DirectTxRateLimitStillPenalizes(t *testing.T) {
	h := newGHSAJC8FTestHost()
	direct := PeerID("direct-flooder")

	for b := 0; b < 3; b++ {
		for i := 0; i <= defaultMaxPerPeerTxsPerSec; i++ {
			p := make([]byte, 16)
			binary.BigEndian.PutUint64(p[:8], uint64(b))
			binary.BigEndian.PutUint64(p[8:], uint64(i))
			msg := &Message{Type: MsgTypeTransaction, From: direct, Payload: p}
			if err := h.handleBaseProtocol(msg); err != nil {
				t.Fatalf("handleBaseProtocol(direct tx %d/%d) returned error: %v", b, i, err)
			}
		}
	}

	// 3 rounds x (50+1) txs guarantee at least 3 rate-limit overflows, which
	// guarantees at least one escalation (score >= 2) regardless of how many
	// 1-second windows elapse during the test.
	if got := h.penaltyManager.GetScore(direct); got < 2 {
		t.Fatalf("direct flooder penalty score = %d, want >= 2 (escalation recorded)", got)
	}
}
