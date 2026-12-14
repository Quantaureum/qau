// Quantaureum Node source, version 1.0.0.
//
// GHSA-jc8f-99c9-mhvr FIX: duplicate-penalty origin tracking.
//
// deliverMessage used to call scorer.RecordDuplicate for EVERY duplicate
// delivery, so normal gossipsub fanout (the same valid message legitimately
// arriving once from each mesh peer) fined every honest participant. This
// file adds a bounded per-message origin tracker: the first duplicate
// delivery from each DISTINCT peer is free (normal fanout race), and only a
// peer re-delivering the same message it already delivered (spam) is
// penalized.
package gossipsub

import "time"

// duplicateOriginKey identifies one message whose duplicate deliveries we
// track. MessageID alone is not enough because the same payload can be
// published on different topics independently.
type duplicateOriginKey struct {
	topic string
	id    MessageID
}

// duplicateOriginEntry records which peers have already been observed
// delivering a duplicate of one message. It is bounded two ways:
// maxDuplicateOriginPeers caps the per-message peer set (a Sybil rotating
// PeerIDs cannot grow one entry unboundedly) and the GossipSub tracker
// holds at most maxDuplicateOriginEntries entries (least-recently-seen
// evicted under pressure).
type duplicateOriginEntry struct {
	peers    map[PeerID]struct{}
	lastSeen time.Time
}

const (
	// maxDuplicateOriginEntries caps the per-GossipSub tracker size
	// (memory bound). Matches the seenMessages cache order of magnitude
	// (GossipSubMaxSeenMessages).
	maxDuplicateOriginEntries = 10000
	// maxDuplicateOriginPeers caps the distinct peers recorded per message.
	// Gossipsub mesh degrees are single-digit to low-tens; 64 leaves a wide
	// margin while keeping one entry bounded.
	maxDuplicateOriginPeers = 64
)

// isRepeatDuplicateOrigin reports whether peer `from` has ALREADY delivered
// a duplicate of the message (topic, id) — i.e. it is a repeat duplicate
// origin worth penalizing. The first delivery from each distinct peer
// registers it and returns false (normal fanout).
//
// The tracker is self-bounding: entries older than ttl are reset lazily on
// access, and when the entry map is at capacity the least-recently-seen
// entry is evicted before inserting. When a single entry's peer set is at
// maxDuplicateOriginPeers, an unseen peer fails OPEN (returns false, no
// penalty) — an honest relay must never be fined because a Sybil inflated
// the tracker.
func (gs *GossipSub) isRepeatDuplicateOrigin(topic string, id MessageID, from PeerID, ttl time.Duration) bool {
	now := time.Now()

	gs.duplicateOriginsMu.Lock()
	defer gs.duplicateOriginsMu.Unlock()

	if gs.duplicateOrigins == nil {
		gs.duplicateOrigins = make(map[duplicateOriginKey]*duplicateOriginEntry)
	}

	key := duplicateOriginKey{topic: topic, id: id}
	entry, exists := gs.duplicateOrigins[key]
	if exists && now.Sub(entry.lastSeen) > ttl {
		// Stale beyond the dedup window: treat as first sight.
		exists = false
	}
	if !exists {
		// Insert a fresh entry, evicting the least-recently-seen entries
		// when at capacity so the map stays bounded.
		for len(gs.duplicateOrigins) >= maxDuplicateOriginEntries {
			gs.evictOldestDuplicateOriginLocked()
		}
		gs.duplicateOrigins[key] = &duplicateOriginEntry{
			peers:    map[PeerID]struct{}{from: {}},
			lastSeen: now,
		}
		return false
	}

	entry.lastSeen = now
	if _, seen := entry.peers[from]; seen {
		// Same peer re-delivering the same message: spam signal, penalize.
		return true
	}
	if len(entry.peers) < maxDuplicateOriginPeers {
		entry.peers[from] = struct{}{}
	}
	// Peer set at capacity with an unseen peer: fail open.
	return false
}

// evictOldestDuplicateOriginLocked removes the least-recently-seen entry.
// Caller must hold gs.duplicateOriginsMu.
func (gs *GossipSub) evictOldestDuplicateOriginLocked() {
	var oldestKey duplicateOriginKey
	var oldest time.Time
	found := false
	for key, entry := range gs.duplicateOrigins {
		if !found || entry.lastSeen.Before(oldest) {
			oldestKey, oldest, found = key, entry.lastSeen, true
		}
	}
	if found {
		delete(gs.duplicateOrigins, oldestKey)
	}
}
