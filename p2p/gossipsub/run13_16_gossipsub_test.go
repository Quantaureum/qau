// Quantaureum Node source, version 1.0.0.
package gossipsub

import (
	"sync/atomic"
	"testing"
	"time"
)

type run13BlockingValidator struct {
	entered chan struct{}
	release chan struct{}
	calls   *int32
}

func (v *run13BlockingValidator) ValidateMessage(msg *Message) error {
	atomic.AddInt32(v.calls, 1)
	select {
	case v.entered <- struct{}{}:
	default:
	}
	<-v.release
	return nil
}

// Regression test for qau.p2p.gossipsub.deliver-dedup-race-double-handler
// (fresh-2026-12-16 run-13): two concurrent deliveries of the same message
// must not both pass dedup and invoke the validator/handler.
func TestRun13ConcurrentDuplicateDeliveryInvokesHandlerOnce(t *testing.T) {
	gs := NewGossipSub(nil, newMockSender())
	if err := gs.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer gs.Stop()

	var validatorCalls int32
	v := &run13BlockingValidator{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		calls:   &validatorCalls,
	}
	gs.SetMessageValidator(v)

	var handlerCalls int32
	handled := make(chan struct{})
	topic, err := gs.JoinTopic(TopicBlocks, func(msg *Message) {
		atomic.AddInt32(&handlerCalls, 1)
		select {
		case <-handled:
		default:
			close(handled)
		}
	})
	if err != nil {
		t.Fatalf("JoinTopic: %v", err)
	}
	_ = topic

	data := []byte("run13-duplicate-payload")
	id := ComputeMessageID(TopicBlocks, data)
	msgA := &Message{ID: id, Topic: TopicBlocks, Data: data, From: PeerID("peerA")}
	msgB := &Message{ID: id, Topic: TopicBlocks, Data: data, From: PeerID("peerB")}

	firstDone := make(chan struct{})
	go func() {
		gs.deliverMessage(msgA)
		close(firstDone)
	}()

	select {
	case <-v.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first delivery never reached the validator")
	}

	secondDone := make(chan struct{})
	go func() {
		gs.deliverMessage(msgB)
		close(secondDone)
	}()
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent duplicate delivery was not deduplicated (blocked on validator)")
	}

	close(v.release)
	select {
	case <-firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("first delivery did not complete")
	}
	select {
	case <-handled:
	case <-time.After(2 * time.Second):
		t.Fatal("first delivery did not reach the topic handler")
	}
	time.Sleep(20 * time.Millisecond)

	if got := atomic.LoadInt32(&handlerCalls); got != 1 {
		t.Fatalf("handler invoked %d times for one message, want 1", got)
	}
	if got := atomic.LoadInt32(&validatorCalls); got != 1 {
		t.Fatalf("validator invoked %d times for one message, want 1", got)
	}
}

// Regression test for gossipsub.missing-forward-entries-recounted-across-heartbeats
// (fresh-2026-12-16 run-16): an entry already evaluated must not be charged
// again on the next heartbeat.
func TestRun16EvaluatedMissingForwardsNotRechargedEveryHeartbeat(t *testing.T) {
	gs := NewGossipSub(nil, newMockSender())
	if err := gs.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer gs.Stop()

	topic, err := gs.JoinTopic(TopicBlocks, func(msg *Message) {})
	if err != nil {
		t.Fatalf("JoinTopic: %v", err)
	}
	topic.meshMu.Lock()
	topic.mesh[PeerID("peerA")] = &peerState{id: PeerID("peerA")}
	topic.mesh[PeerID("peerB")] = &peerState{id: PeerID("peerB")}
	topic.meshMu.Unlock()

	for i := byte(0); i < 3; i++ {
		msg := &Message{
			ID:    ComputeMessageID(TopicBlocks, []byte{i}),
			Topic: TopicBlocks,
			From:  PeerID("peerA"),
			Data:  []byte{i},
		}
		gs.recordMeshDelivery(msg)
	}

	if total := gs.evaluateMissingForwards(topic); total != 3 {
		t.Fatalf("first heartbeat totalDeliveries = %d, want 3", total)
	}
	if c := gs.scorer.GetMissingForwardCount(PeerID("peerB")); c != 3 {
		t.Fatalf("peerB missing forwards after first heartbeat = %d, want 3", c)
	}

	if total := gs.evaluateMissingForwards(topic); total != 0 {
		t.Fatalf("second heartbeat totalDeliveries = %d, want 0", total)
	}
	if c := gs.scorer.GetMissingForwardCount(PeerID("peerB")); c != 3 {
		t.Fatalf("peerB missing forwards re-charged on second heartbeat: got %d, want 3", c)
	}
}
