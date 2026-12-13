// Quantaureum Node source, version 1.0.0.
package gossipsub

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// TestGHSAJC8F_FirstDuplicateFromEachPeerFree verifies requirement 3: the
// first duplicate delivery of a message from each distinct peer is normal
// mesh fanout and must not be penalized; only a peer re-delivering the same
// message it already delivered is a verifiable duplicate origin.
func TestGHSAJC8F_FirstDuplicateFromEachPeerFree(t *testing.T) {
	gs := &GossipSub{}
	id := MessageID{1, 2, 3, 4}
	ttl := time.Minute

	peerA := PeerID("peer-a")
	peerB := PeerID("peer-b")

	if gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, peerA, ttl) {
		t.Fatalf("first duplicate delivery from peer-a must not be flagged")
	}
	if gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, peerB, ttl) {
		t.Fatalf("first duplicate delivery from peer-b must not be flagged (distinct origin)")
	}
	if !gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, peerA, ttl) {
		t.Fatalf("second duplicate delivery from peer-a (same origin) must be flagged")
	}
	if !gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, peerA, ttl) {
		t.Fatalf("third duplicate delivery from peer-a must also be flagged")
	}
}

// TestGHSAJC8F_DuplicateOriginTTLExpiry verifies the tracker is TTL-aligned
// with the dedup cache: after the dedup window lapses, the same peer
// delivering the same message again is treated as a first sighting, because
// the message may genuinely have re-entered the mesh.
func TestGHSAJC8F_DuplicateOriginTTLExpiry(t *testing.T) {
	gs := &GossipSub{}
	id := MessageID{9, 9}
	peer := PeerID("peer")
	shortTTL := 10 * time.Millisecond

	if gs.isRepeatDuplicateOrigin("qau_txs_v1", id, peer, shortTTL) {
		t.Fatalf("first sighting must not be flagged")
	}
	time.Sleep(3 * shortTTL)
	if gs.isRepeatDuplicateOrigin("qau_txs_v1", id, peer, shortTTL) {
		t.Fatalf("same peer after TTL expiry must be treated as a fresh sighting")
	}
}

// TestGHSAJC8F_DuplicateOriginTrackerBounded verifies the tracker map cannot
// grow without bound (requirement 7): inserting more distinct messages than
// maxDuplicateOriginEntries evicts and keeps the map at the cap.
func TestGHSAJC8F_DuplicateOriginTrackerBounded(t *testing.T) {
	gs := &GossipSub{}
	ttl := time.Minute

	for i := 0; i < maxDuplicateOriginEntries+100; i++ {
		var id MessageID
		binary.BigEndian.PutUint16(id[:2], uint16(i))
		gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, PeerID("p"), ttl)
	}

	if len(gs.duplicateOrigins) != maxDuplicateOriginEntries {
		t.Fatalf("tracker size = %d, want %d (bounded map)", len(gs.duplicateOrigins), maxDuplicateOriginEntries)
	}
}

// TestGHSAJC8F_DuplicateOriginPeerCapFailsOpen verifies the per-message peer
// set is bounded and fails OPEN (no penalty) once at capacity, so a Sybil
// rotating PeerIDs cannot weaponize the tracker against honest relays.
func TestGHSAJC8F_DuplicateOriginPeerCapFailsOpen(t *testing.T) {
	gs := &GossipSub{}
	var id MessageID
	id[0] = 42
	ttl := time.Minute

	for i := 0; i < maxDuplicateOriginPeers; i++ {
		peer := PeerID(fmt.Sprintf("peer-%d", i))
		if gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, peer, ttl) {
			t.Fatalf("first sighting from %s must not be flagged", peer)
		}
	}
	// Peer set is now at capacity: any additional DISTINCT peer must fail
	// open — the tracker must never fine an honest relay because a Sybil
	// inflated the per-message peer set.
	for i := maxDuplicateOriginPeers; i < maxDuplicateOriginPeers+6; i++ {
		peer := PeerID(fmt.Sprintf("peer-%d", i))
		if gs.isRepeatDuplicateOrigin("qau_blocks_v1", id, peer, ttl) {
			t.Fatalf("peer %s beyond the per-message cap must fail open (no penalty)", peer)
		}
	}
}
