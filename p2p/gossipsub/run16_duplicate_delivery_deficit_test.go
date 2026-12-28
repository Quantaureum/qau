// Quantaureum Node source, version 1.0.0.
// Package gossipsub — run-16 regression test for the missing-forward deficit
// tracker on the duplicate delivery path.
package gossipsub

import "testing"

// TestRun16_DuplicateDeliveryRecordedInDeficitTracker verifies that a mesh
// peer which forwards a message already received from another peer is
// recorded in the topic deficit tracker, so evaluateMissingForwards does not
// charge it with a missing forward.
func TestRun16_DuplicateDeliveryRecordedInDeficitTracker(t *testing.T) {
	sender := newMockSender()
	gs := NewGossipSub(nil, sender)
	gs.Start()
	defer gs.Stop()

	if _, err := gs.JoinTopic(TopicCRL, func(msg *Message) {}); err != nil {
		t.Fatalf("JoinTopic failed: %v", err)
	}

	gs.topicsMu.RLock()
	topic := gs.topics[TopicCRL]
	gs.topicsMu.RUnlock()

	data := []byte("run16 duplicate delivery payload")
	id := ComputeMessageID(TopicCRL, data)
	first, err := EncodeRPC(&RPC{Messages: []*Message{{
		ID:    id,
		Topic: TopicCRL,
		From:  PeerID("peerA"),
		Data:  data,
		SeqNo: 1,
	}}})
	if err != nil {
		t.Fatalf("EncodeRPC first: %v", err)
	}
	if err := gs.HandleRPC("peerA", first); err != nil {
		t.Fatalf("HandleRPC first: %v", err)
	}

	dup, err := EncodeRPC(&RPC{Messages: []*Message{{
		ID:    id,
		Topic: TopicCRL,
		From:  PeerID("peerB"),
		Data:  data,
		SeqNo: 1,
	}}})
	if err != nil {
		t.Fatalf("EncodeRPC duplicate: %v", err)
	}
	if err := gs.HandleRPC("peerB", dup); err != nil {
		t.Fatalf("HandleRPC duplicate: %v", err)
	}

	topic.deliveredMsgPeersMu.Lock()
	peers := topic.deliveredMsgPeers[id]
	_, hasA := peers[PeerID("peerA")]
	_, hasB := peers[PeerID("peerB")]
	topic.deliveredMsgPeersMu.Unlock()
	if !hasA {
		t.Errorf("peerA missing from delivering-peers set")
	}
	if !hasB {
		t.Errorf("REGRESSION: peerB (duplicate forwarder) missing from delivering-peers set")
	}
}
