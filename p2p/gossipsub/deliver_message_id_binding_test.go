// Quantaureum Node source, version 1.0.0.
// Package gossipsub — receive-path message-identity binding regression tests.
//
// Dedup-collision fix: DecodeRPC copied the attacker-controlled wire-declared
// msg.ID verbatim, and deliverMessage keyed the dedup cache, IWANT-promise
// bookkeeping, mesh-delivery tracking, the IHAVE cache and mesh
// re-propagation on it without ever verifying it against
// ComputeMessageID(topic, data). A malicious peer could announce the identity
// of a legitimate message M (learnable from IHAVE advertisements or
// computable from known bytes) while delivering substitute content D_other:
// the receiver validated D_other, cached ID_M as seen, delivered D_other and
// forwarded the poisoned identity to its mesh — so the real M was later
// dropped as a "duplicate" and a pending IWANT promise for ID_M was fulfilled
// with junk. The fix re-derives the identity at the top of deliverMessage
// (the single choke point feeding all of the above bookkeeping), so frames
// are processed under their true (topic, data) identity.
package gossipsub

import (
	"testing"
	"time"
)

// TestDeliverMessage_RecomputedIDPreventsSuppressionCollision verifies the
// core suppression scenario: a frame carrying a legitimate message's identity
// with substitute content must NOT poison the dedup cache for that identity,
// so the real message is still delivered afterwards. Production surface: the
// only non-test joined topic is TopicCRL (with a nil topic validator, i.e.
// the noOpValidator default).
func TestDeliverMessage_RecomputedIDPreventsSuppressionCollision(t *testing.T) {
	sender := newMockSender()
	gs := NewGossipSub(nil, sender)
	gs.Start()
	defer gs.Stop()

	delivered := make(chan string, 10)
	if _, err := gs.JoinTopic(TopicCRL, func(msg *Message) {
		delivered <- string(msg.Data)
	}); err != nil {
		t.Fatalf("JoinTopic failed: %v", err)
	}

	dataM := []byte("legitimate CRL snapshot M")
	dataOther := []byte("previously valid substitute payload D_other")
	idM := ComputeMessageID(TopicCRL, dataM)

	// Attack frame: declared ID_M carrying substitute content D_other.
	attack, err := EncodeRPC(&RPC{Messages: []*Message{{
		ID:    idM,
		Topic: TopicCRL,
		Data:  dataOther,
		SeqNo: 1,
	}}})
	if err != nil {
		t.Fatalf("EncodeRPC (attack frame): %v", err)
	}
	if err := gs.HandleRPC("attacker", attack); err != nil {
		t.Fatalf("HandleRPC (attack frame): %v", err)
	}

	// The substitute content is delivered under its true identity.
	select {
	case got := <-delivered:
		if got != string(dataOther) {
			t.Fatalf("unexpected payload delivered for attack frame: %q", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("attack frame substitute content was not delivered (unexpected)")
	}

	// Now the real message M arrives from an honest peer with its correct
	// identity. Pre-fix, hasSeenMessage(ID_M) was already poisoned by the
	// attack frame and M was dropped as a duplicate.
	honest, err := EncodeRPC(&RPC{Messages: []*Message{{
		ID:    idM,
		Topic: TopicCRL,
		Data:  dataM,
		SeqNo: 2,
	}}})
	if err != nil {
		t.Fatalf("EncodeRPC (honest frame): %v", err)
	}
	if err := gs.HandleRPC("honestPeer", honest); err != nil {
		t.Fatalf("HandleRPC (honest frame): %v", err)
	}

	select {
	case got := <-delivered:
		if got != string(dataM) {
			t.Fatalf("unexpected payload delivered for the real message: %q", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("REGRESSION: legitimate message M was suppressed as a duplicate — " +
			"dedup keyed on the unverified wire-declared message ID")
	}

	// The dedup cache must key on computed identities: both payloads are
	// seen under their computed IDs.
	gs.topicsMu.RLock()
	topic := gs.topics[TopicCRL]
	gs.topicsMu.RUnlock()
	topic.cacheMu.RLock()
	seenOther := topic.hasSeenMessage(ComputeMessageID(TopicCRL, dataOther))
	seenM := topic.hasSeenMessage(idM)
	topic.cacheMu.RUnlock()
	if !seenOther || !seenM {
		t.Fatalf("dedup cache does not key computed identities: seenOther=%v seenM=%v", seenOther, seenM)
	}
}

// TestDeliverMessage_CollisionFrameDoesNotFulfillIWANTPromise verifies the
// promise-poisoning scenario: a pending IWANT promise for the identity of a
// legitimate message M must NOT be satisfied by a frame that declares ID_M
// while carrying substitute content. Pre-fix, deliverMessage deleted the
// promise keyed on the declared ID, so the requesting peer kept the junk
// payload and stopped re-requesting.
func TestDeliverMessage_CollisionFrameDoesNotFulfillIWANTPromise(t *testing.T) {
	sender := newMockSender()
	gs := NewGossipSub(nil, sender)
	gs.Start()
	defer gs.Stop()

	if _, err := gs.JoinTopic(TopicCRL, func(msg *Message) {}); err != nil {
		t.Fatalf("JoinTopic failed: %v", err)
	}

	dataM := []byte("legitimate CRL snapshot M")
	dataOther := []byte("previously valid substitute payload D_other")
	idM := ComputeMessageID(TopicCRL, dataM)

	// Plant a pending IWANT promise for M's identity, as if the peer had
	// advertised M via IHAVE and we had requested it via IWANT.
	gs.iwantPromisesMu.Lock()
	gs.iwantPromises[idM] = &iwantPromise{peer: "attacker", sentAt: time.Now()}
	gs.iwantPromisesMu.Unlock()

	attack, err := EncodeRPC(&RPC{Messages: []*Message{{
		ID:    idM, // declared: M's identity
		Topic: TopicCRL,
		Data:  dataOther, // actual: substitute content
		SeqNo: 1,
	}}})
	if err != nil {
		t.Fatalf("EncodeRPC: %v", err)
	}
	if err := gs.HandleRPC("attacker", attack); err != nil {
		t.Fatalf("HandleRPC: %v", err)
	}

	gs.iwantPromisesMu.Lock()
	_, stillPending := gs.iwantPromises[idM]
	gs.iwantPromisesMu.Unlock()
	if !stillPending {
		t.Fatal("REGRESSION: IWANT promise for M's identity was fulfilled by a frame carrying substitute content — " +
			"promise bookkeeping keyed on the unverified wire-declared message ID")
	}
}
