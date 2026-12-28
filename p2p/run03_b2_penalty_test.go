// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"testing"
	"time"
)

// TestRun03P2P_PenaltyDeescalatesAfterBlacklistExpiry verifies the penalty
// level is synchronized with Blacklist expiry: once a temp/long ban has
// expired, the entry is no longer "banned" and its score decays again;
// otherwise a single ban permanently ratchets a peer toward PermBan.
func TestRun03P2P_PenaltyDeescalatesAfterBlacklistExpiry(t *testing.T) {
	pm := &PenaltyManager{
		entries:       make(map[PeerID]*penaltyEntry),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
		decayInterval: 100 * time.Millisecond,
		decayAmount:   5,
	}
	bl := NewBlacklist()
	defer bl.Stop()
	pm.SetBlacklist(bl)

	peerID := PeerID("run03-expiry-peer")
	for i := 0; i < 10; i++ {
		pm.RecordViolation(peerID, ViolationBadMessage) // score 10 -> TempBan
	}
	if pm.GetLevel(peerID) != PenaltyTempBan {
		t.Fatalf("expected TempBan, got %s", pm.GetLevel(peerID))
	}
	if !bl.IsBlacklisted(peerID) {
		t.Fatal("expected peer blacklisted at TempBan")
	}

	// Simulate the 5m temp ban having expired in the Blacklist: the peer entry
	// is past its expiry, so the peer is no longer banned.
	bl.mu.Lock()
	bl.peers[peerID].expiresAt = time.Now().Add(-time.Second)
	bl.mu.Unlock()
	if bl.IsBlacklisted(peerID) {
		t.Fatal("test setup: peer blacklist entry should be expired")
	}

	// Let the 2*interval quiet window elapse, then run one decay pass.
	time.Sleep(250 * time.Millisecond)
	pm.decayAll()

	if got := pm.GetScore(peerID); got >= 10 {
		t.Fatalf("score did not decay after blacklist expiry: got %d, want < 10", got)
	}
	if got := pm.GetLevel(peerID); got != PenaltyWarning {
		t.Fatalf("level did not de-escalate after expired temp ban decayed below threshold: got %s, want warning", got)
	}
}

// TestRun03P2P_PenaltyActiveBanStillDoesNotDecay is the security half of the
// ratchet fix: while a ban is still effective the score must NOT decay.
func TestRun03P2P_PenaltyActiveBanStillDoesNotDecay(t *testing.T) {
	pm := &PenaltyManager{
		entries:       make(map[PeerID]*penaltyEntry),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
		decayInterval: 100 * time.Millisecond,
		decayAmount:   5,
	}
	bl := NewBlacklist()
	defer bl.Stop()
	pm.SetBlacklist(bl)

	peerID := PeerID("run03-active-ban-peer")
	for i := 0; i < 10; i++ {
		pm.RecordViolation(peerID, ViolationBadMessage)
	}
	time.Sleep(250 * time.Millisecond)
	pm.decayAll()

	if got := pm.GetScore(peerID); got != 10 {
		t.Fatalf("active temp ban decayed: score %d, want 10", got)
	}
	if got := pm.GetLevel(peerID); got != PenaltyTempBan {
		t.Fatalf("active temp ban de-escalated: level %s, want temp_ban", got)
	}
}

// TestRun03P2P_PenaltyPermBanNeverDecays verifies permanent bans are floored
// at PermBan and never de-escalate, while still being bounded by pruning.
func TestRun03P2P_PenaltyPermBanNeverDecays(t *testing.T) {
	pm := &PenaltyManager{
		entries:       make(map[PeerID]*penaltyEntry),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
		decayInterval: 100 * time.Millisecond,
		decayAmount:   5,
	}
	bl := NewBlacklist()
	defer bl.Stop()
	pm.SetBlacklist(bl)

	peerID := PeerID("run03-perm-peer")
	for i := 0; i < 60; i++ {
		pm.RecordViolation(peerID, ViolationBadMessage)
	}
	if pm.GetLevel(peerID) != PenaltyPermBan {
		t.Fatalf("expected PermBan, got %s", pm.GetLevel(peerID))
	}
	time.Sleep(250 * time.Millisecond)
	for i := 0; i < 5; i++ {
		pm.decayAll()
	}
	if got := pm.GetLevel(peerID); got != PenaltyPermBan {
		t.Fatalf("PermBan de-escalated: got %s", got)
	}
	if got := pm.GetScore(peerID); got != 60 {
		t.Fatalf("PermBan score changed: got %d, want 60", got)
	}
	if !bl.IsBlacklisted(peerID) {
		t.Fatal("PermBan lost its blacklist entry")
	}
}
