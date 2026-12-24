// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p/gossipsub"
)

type r4qauBSender struct {
	mu    sync.Mutex
	sent  map[gossipsub.PeerID]int
	peers []gossipsub.PeerID
}

func (s *r4qauBSender) SendGossipSub(p gossipsub.PeerID, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent[p]++
	return nil
}

func (s *r4qauBSender) GetConnectedPeers() []gossipsub.PeerID {
	return append([]gossipsub.PeerID(nil), s.peers...)
}

func (s *r4qauBSender) GetPeerScore(gossipsub.PeerID) float64 { return 0 }

// TestR4QauB_UnauthenticatedCRLNotForwarded verifies that a CRL-topic
// message failing issuer authentication is dropped at the router and never
// forwarded to mesh peers.
func TestR4QauB_UnauthenticatedCRLNotForwarded(t *testing.T) {
	bdb := setupTestCertManagerR13CRIT003(t)
	defer bdb.cleanup()

	h := &Host{certManager: bdb.ncm}
	sender := &r4qauBSender{
		sent:  make(map[gossipsub.PeerID]int),
		peers: []gossipsub.PeerID{"meshPeer"},
	}
	gs := gossipsub.NewGossipSub(nil, sender)
	gs.Start()
	defer gs.Stop()
	gs.SetMessageValidator(h)

	if _, err := gs.JoinTopic(gossipsub.TopicCRL, h.handleCRLMessage); err != nil {
		t.Fatalf("JoinTopic failed: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	snap := &CRLSnapshot{
		RevokedSNs:  map[string]int64{"sn-r4qau-b": time.Now().Unix()},
		LastUpdated: time.Now().Unix(),
		Version:     1,
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	rpc := &gossipsub.RPC{
		Messages: []*gossipsub.Message{{
			ID:    gossipsub.ComputeMessageID(gossipsub.TopicCRL, data),
			Topic: gossipsub.TopicCRL,
			Data:  data,
			SeqNo: 1,
		}},
	}
	payload, err := gossipsub.EncodeRPC(rpc)
	if err != nil {
		t.Fatalf("EncodeRPC failed: %v", err)
	}
	if err := gs.HandleRPC("attackerPeer", payload); err != nil {
		t.Fatalf("HandleRPC failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	sender.mu.Lock()
	forwarded := sender.sent["meshPeer"]
	sender.mu.Unlock()
	if forwarded != 0 {
		t.Fatalf("unauthenticated CRL message was forwarded %d time(s) to mesh peers", forwarded)
	}
}
