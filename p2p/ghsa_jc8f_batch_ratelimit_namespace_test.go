// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// R1-F1 regression tests (GHSA-jc8f-99c9-mhvr re-review): batch-relayed
// sub-messages must consume their own rate-limit namespace, not the
// direct-connection per-peer bucket of the honest relay that forwarded the
// batch. Pre-fix, a flood of batch sub-messages drained the relay's shared
// bucket, so the relay's subsequent DIRECT messages hit
// ErrRateLimitExceeded and were scored as rate-limit violations.

// ghsaBatchTxPayload builds a unique 16-byte transaction payload.
func ghsaBatchTxPayload(round, i uint64) []byte {
	p := make([]byte, 16)
	binary.BigEndian.PutUint64(p[:8], round)
	binary.BigEndian.PutUint64(p[8:], i)
	return p
}

// TestGHSAJC8F_BatchFloodDoesNotDrainDirectTxBucket verifies requirement (a)
// on the transaction fast path: a batch flood of rate-limited sub-messages
// from a relay must not starve the relay's DIRECT tx bucket. Pre-fix the
// batch sub-txs consumed the same txRateLimiter bucket as direct txs, so the
// direct tx below was dropped and scored as a ViolationRateLimit.
func TestGHSAJC8F_BatchFloodDoesNotDrainDirectTxBucket(t *testing.T) {
	h := newGHSAJC8FTestHost()
	relay := PeerID("honest-relay")

	// One batch carrying more txs than the per-peer limit (50/sec); the
	// handler re-attributes every sub-message to msg.From (the relay).
	subs := make([]*Message, defaultMaxPerPeerTxsPerSec+20)
	for i := range subs {
		subs[i] = &Message{Type: MsgTypeTransaction, Payload: ghsaBatchTxPayload(0, uint64(i))}
	}
	batch := &Message{Type: MsgTypeBatch, From: relay, Payload: buildGHSAJC8FBatch(t, subs)}
	if err := h.handleBaseProtocol(batch); err != nil {
		t.Fatalf("handleBaseProtocol(batch) returned error: %v", err)
	}
	// Drain whatever the batch forwarded so only the direct tx remains.
	for len(h.txCh) > 0 {
		<-h.txCh
	}

	// A DIRECT transaction from the same relay, sent immediately after the
	// batch flood. It must not be rate-limited by the batch traffic.
	direct := &Message{Type: MsgTypeTransaction, From: relay, Payload: ghsaBatchTxPayload(1, 0)}
	if err := h.handleBaseProtocol(direct); err != nil {
		t.Fatalf("handleBaseProtocol(direct tx) returned error: %v", err)
	}
	select {
	case got := <-h.txCh:
		if !bytes.Equal(got, direct.Payload) {
			t.Fatalf("direct tx payload mismatch: got %d bytes, want %d", len(got), len(direct.Payload))
		}
	default:
		t.Fatalf("direct tx from relay was rate-limited by preceding batch flood (batch traffic not namespaced from direct bucket)")
	}

	// Drop-only invariant for batch overflow must also be preserved.
	if got := h.penaltyManager.GetScore(relay); got != 0 {
		t.Fatalf("relay penalty score = %d, want 0 (batch overflow stays drop-only)", got)
	}
}

// TestGHSAJC8F_BatchTxsStillRateLimitedInOwnNamespace verifies requirement
// (b): the separate batch namespace must still enforce the per-peer tx rate
// limit — isolation must not turn into a bypass for batch-relayed traffic.
func TestGHSAJC8F_BatchTxsStillRateLimitedInOwnNamespace(t *testing.T) {
	h := newGHSAJC8FTestHost()
	relay := PeerID("honest-relay")

	// First batch: limit+25 txs — the excess over the per-second limit must
	// be dropped even though the batch namespace starts out fresh.
	subs := make([]*Message, defaultMaxPerPeerTxsPerSec+25)
	for i := range subs {
		subs[i] = &Message{Type: MsgTypeTransaction, Payload: ghsaBatchTxPayload(0, uint64(i))}
	}
	batch := &Message{Type: MsgTypeBatch, From: relay, Payload: buildGHSAJC8FBatch(t, subs)}
	if err := h.handleBaseProtocol(batch); err != nil {
		t.Fatalf("handleBaseProtocol(batch) returned error: %v", err)
	}
	if n := len(h.txCh); n != defaultMaxPerPeerTxsPerSec {
		t.Fatalf("txCh length after batch flood = %d, want exactly %d (batch traffic must stay rate-limited in its own namespace)", n, defaultMaxPerPeerTxsPerSec)
	}

	// A second batch within the same window is still throttled.
	batch2 := &Message{Type: MsgTypeBatch, From: relay, Payload: buildGHSAJC8FBatch(t, []*Message{
		{Type: MsgTypeTransaction, Payload: ghsaBatchTxPayload(1, 0)},
	})}
	if err := h.handleBaseProtocol(batch2); err != nil {
		t.Fatalf("handleBaseProtocol(second batch) returned error: %v", err)
	}
	if n := len(h.txCh); n != defaultMaxPerPeerTxsPerSec {
		t.Fatalf("txCh length after second batch = %d, want %d (batch namespace still throttled within the window)", n, defaultMaxPerPeerTxsPerSec)
	}

	// Drop-only invariant preserved: no penalty for batch-relayed overflow.
	if got := h.penaltyManager.GetScore(relay); got != 0 {
		t.Fatalf("relay penalty score = %d, want 0 (batch overflow stays drop-only)", got)
	}
}

// TestGHSAJC8F_BatchFloodDoesNotDrainDirectValidatorBucket verifies
// requirement (a) on the validator budget: a flood of batch sub-messages
// (From re-attributed to the relay, fromBatchRelay set, exactly as the batch
// handler does) must not exhaust the shared (peer, type) validator budget
// that DIRECT messages from the same relay depend on. Pre-fix, the direct
// message below hit ErrRateLimitExceeded, which readLoop scores as a
// violation (temp-ban path).
func TestGHSAJC8F_BatchFloodDoesNotDrainDirectValidatorBucket(t *testing.T) {
	v := NewMessageValidator()
	relay := PeerID("honest-relay")
	// Default validator budget: 1000 msgs/sec per peer per type
	// (NewMessageValidator: newMessageRateLimiter(1000, time.Second)).
	const validatorPerSec = 1000

	for i := 0; i < validatorPerSec; i++ {
		sub := &Message{
			Type:           MsgTypeTransaction,
			From:           relay,
			fromBatchRelay: true,
			Payload:        ghsaBatchTxPayload(0, uint64(i)),
		}
		if err := v.ValidateMessage(sub); err != nil {
			t.Fatalf("batch sub-message %d rejected: %v", i, err)
		}
	}

	// A DIRECT message from the same relay must still validate.
	direct := &Message{Type: MsgTypeTransaction, From: relay, Payload: ghsaBatchTxPayload(1, 999)}
	if err := v.ValidateMessage(direct); err != nil {
		t.Fatalf("direct message from relay rejected after batch flood: %v (validator budget not namespaced from batch traffic)", err)
	}

	// The batch namespace itself must still be exhausted within the window.
	extra := &Message{
		Type:           MsgTypeTransaction,
		From:           relay,
		fromBatchRelay: true,
		Payload:        ghsaBatchTxPayload(2, 0),
	}
	if err := v.ValidateMessage(extra); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("batch-namespace message after flood: err = %v, want ErrRateLimitExceeded (batch traffic must stay rate-limited)", err)
	}
}
