// Quantaureum Node source, version 1.0.0.
package node

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/types"
)

// Regression test for qau.snap.data-phase-no-timeout-pinned-peer
// (fresh-2026-12-16 run-11): a pinned snap server that stalls the
// bytecode/storage data phase must be aborted by the stall watchdog instead
// of keeping the session open forever.
func TestRun11SnapDataPhaseStallWatchdogAbortsSession(t *testing.T) {
	old := snapDataStallTimeout
	snapDataStallTimeout = 200 * time.Millisecond
	t.Cleanup(func() { snapDataStallTimeout = old })

	s := &Syncer{}
	s.mu.Lock()
	s.snapSyncing = true
	s.snapServerChosen = true
	s.snapServerPeer = p2p.PeerID("stalled-server")
	s.snapDataPhase = true
	s.snapTargetBlock = 10
	s.snapCodeWanted = map[types.Hash]bool{{0x01}: true}
	s.snapStorageWanted = map[types.Address]bool{}
	s.armSnapDataWatchdogLocked()
	s.mu.Unlock()

	// Progress re-arms the watchdog: the first deadline must not fire.
	time.Sleep(100 * time.Millisecond)
	s.mu.Lock()
	s.armSnapDataWatchdogLocked()
	s.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	s.mu.RLock()
	stillOpen := s.snapDataPhase && s.snapSyncing
	s.mu.RUnlock()
	if !stillOpen {
		t.Fatal("watchdog fired despite accepted progress re-arming it")
	}

	// With no further progress the watchdog must abort the session.
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.RLock()
		phase := s.snapDataPhase
		syncing := s.snapSyncing
		s.mu.RUnlock()
		if !phase && !syncing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stalled snap data phase was not aborted by the watchdog")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !s.IsFullSyncMode() {
		t.Fatal("stalled snap data phase abort must force full sync")
	}
}
