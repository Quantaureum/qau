package node

// AUDIT REGRESSION (qau.p2p/statusch-unauthenticated-forward-height-drive +
// qau.node/syncer-status-consumer-unauthenticated-height-drive):
//
// statusCh used to forward every decodable status frame with no
// authentication context, and HandleStatusMessage treated a peer-supplied
// BestHeight as sync truth after only network/genesis/plausibility checks.
// Any connected peer could therefore move highestKnown forward, flip the
// node into sync mode and trigger block requests with a plausible-but-forged
// height. The p2p host now carries its signature-verification result with
// the frame (PeerMessage.Authenticated); the syncer accepts presence and
// at/below-own heights from unauthenticated peers but requires a verified
// status to drive forward.

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p"
)

func TestStatusUnauthenticatedCannotDriveForward(t *testing.T) {
	s := newREG03Syncer(t, -1200, time.Minute, 12*time.Second)

	// Plausible (within maxCredibleHeight) but forged, and unsigned.
	s.HandleStatusMessage(&p2p.StatusMessage{NetworkID: 1668, BestHeight: 100}, p2p.PeerID("anon"), false)
	if s.IsSyncing() {
		t.Fatal("an unauthenticated forward height must not enable the sync/production gate")
	}
	if s.highestKnown != 0 {
		t.Fatalf("an unauthenticated height must not raise highestKnown, got %d", s.highestKnown)
	}
	if _, ok := s.peerHeights[p2p.PeerID("anon")]; ok {
		t.Fatal("an unauthenticated forward height must not be recorded as a peer height")
	}
	if !s.PeerStatusReceived() {
		t.Fatal("an unauthenticated status must still count as peer presence (cold-start unblock)")
	}

	// The same height from a signature-verified peer drives sync.
	s.HandleStatusMessage(&p2p.StatusMessage{NetworkID: 1668, BestHeight: 100}, p2p.PeerID("val"), true)
	if !s.IsSyncing() {
		t.Fatal("a signature-verified credible height must still enable sync mode")
	}
	if s.highestKnown != 100 {
		t.Fatalf("highestKnown=%d want 100 after an authenticated status", s.highestKnown)
	}

	// At/below our own height: harmless bookkeeping even when unsigned.
	s.peerHeights = make(map[p2p.PeerID]uint64)
	s.currentHeight = 50
	s.highestKnown = 50
	s.HandleStatusMessage(&p2p.StatusMessage{NetworkID: 1668, BestHeight: 40}, p2p.PeerID("anon2"), false)
	if h, ok := s.peerHeights[p2p.PeerID("anon2")]; !ok || h != 40 {
		t.Fatalf("an at/below-own unauthenticated height should be recorded, got (%d,%v)", h, ok)
	}
	if s.highestKnown != 50 {
		t.Fatalf("recording an at/below-own height must not move highestKnown forward: %d", s.highestKnown)
	}

	// Above our own height from an unsigned peer: still blocked.
	s.HandleStatusMessage(&p2p.StatusMessage{NetworkID: 1668, BestHeight: 60}, p2p.PeerID("anon3"), false)
	if _, ok := s.peerHeights[p2p.PeerID("anon3")]; ok {
		t.Fatal("an unauthenticated forward height above our current height must be dropped")
	}
	if s.highestKnown != 50 {
		t.Fatalf("an unauthenticated forward height must leave highestKnown at 50, got %d", s.highestKnown)
	}
}
