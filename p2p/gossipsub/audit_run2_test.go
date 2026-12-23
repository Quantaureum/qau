// Quantaureum Node source, version 1.0.0.
package gossipsub

import "testing"

type auditRun2CountingVerifier struct{ calls int }

func (v *auditRun2CountingVerifier) VerifyPayload(string, []byte) error {
	v.calls++
	return nil
}

func TestAuditRun2UnknownTopicMessageSkipsPayloadVerification(t *testing.T) {
	gs := &GossipSub{
		topics: make(map[string]*Topic),
		scorer: NewPeerScorer(),
	}
	verifier := &auditRun2CountingVerifier{}
	gs.payloadVerifier = verifier
	gs.deliverMessage(&Message{
		Topic: TopicBlocks,
		Data:  []byte("payload"),
		From:  "peer-audit",
	})
	if verifier.calls != 0 {
		t.Fatalf("payload verifier called %d times for an unsubscribed topic", verifier.calls)
	}
}

func TestAuditRun2IHaveZeroIDsCannotGrowScorerTopics(t *testing.T) {
	gs := newTestGossipSubR21(t)
	peer := PeerID("peer-audit")
	if !gs.allowIHave(peer, 0) {
		t.Fatal("zero-count call was unexpectedly rejected")
	}
	for round := 0; round < 50; round++ {
		entries := make([]*ControlIHave, GossipSubMaxIHave)
		for i := range entries {
			entries[i] = &ControlIHave{Topic: auditRun2Topic(round, i), MessageIDs: nil}
		}
		gs.handleControl(peer, &ControlMessage{IHave: entries})
	}
	gs.scorer.mu.RLock()
	s := gs.scorer.scores[peer]
	count := 0
	if s != nil {
		count = len(s.topics)
	}
	gs.scorer.mu.RUnlock()
	if count > maxScoredTopicsPerPeer {
		t.Fatalf("scorer retained %d topics, cap is %d", count, maxScoredTopicsPerPeer)
	}
	gs.ihaveRateMu.Lock()
	tracker := gs.ihaveRateLimit[peer]
	cost := 0
	if tracker != nil {
		cost = tracker.count
	}
	gs.ihaveRateMu.Unlock()
	if cost == 0 || cost > 4096 {
		t.Fatalf("IHAVE entry budget accounting wrong: %d", cost)
	}
}

func auditRun2Topic(round, i int) string {
	return "unknown-topic-" + string(rune('a'+round%26)) + "-" + string(rune('a'+round/26)) + "-" + auditRun2Itoa(i)
}

func auditRun2Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [4]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
