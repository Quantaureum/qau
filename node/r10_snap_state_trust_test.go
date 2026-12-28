// Quantaureum Node source, version 1.0.0.
package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/core"
	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// r10_stageCodeAccount runs completeSnapSync over a session whose account
// record points at a code hash, so the post-account bytecode phase is required.
func r10_stageCodeAccount(t *testing.T) (*pivotMarker_incidentShape, types.Hash, types.Hash, []byte) {
	t.Helper()
	p := pivotMarker_newIncidentShape(t)
	code := []byte{0x60, 0x00, 0x60, 0x00, 0xf3}
	hash := types.Keccak256Hash(code)
	addr := types.BytesToAddress([]byte{0x71})
	acc := &state.Account{Nonce: 1, Balance: big.NewInt(7), CodeHash: hash}
	data := acc.Encode()
	root := pivotMarker_verifiedRoot(t, addr, data)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)
	pivotHeader := pivotMarker_pivotHeader(t, p, blocks[1].Header, root)
	p.s.mu.Lock()
	p.s.blockValidator = core.NewBlockValidator(1333, 30000000)
	p.s.snapSyncing = true
	p.s.snapTargetBlock = 10
	p.s.snapTargetHeader = pivotHeader
	p.s.currentHeight = 0
	p.s.snapAccounts = map[types.Address][]byte{addr: data}
	p.s.mu.Unlock()
	p.s.completeSnapSync()
	return p, hash, root, code
}

// TestRun10_SnapStateTrustDeferredUntilDataPhase verifies that a snap session
// with pending bytecode does not lift the verified floor or persist the pivot
// marker until the data phase completes, and that a data-phase abort leaves
// the pivot state untrusted.
func TestRun10_SnapStateTrustDeferredUntilDataPhase(t *testing.T) {
	p, _, _, _ := r10_stageCodeAccount(t)
	s := p.s

	s.mu.RLock()
	verified := s.stateVerifiedHeight
	phase := s.snapDataPhase
	s.mu.RUnlock()
	if !phase {
		t.Fatal("precondition: a code-hash account must open the bytecode data phase")
	}
	if verified == 10 {
		t.Fatalf("stateVerifiedHeight = %d before the bytecode phase completed; account-only state must not be trusted", verified)
	}
	if _, _, ok := p.bs.SnapPivotMarker(); ok {
		t.Fatal("pivot marker persisted before the bytecode phase completed; a later data-phase failure would leave it trusted across restart")
	}

	s.abortSnapSession("simulated data-phase failure")

	s.mu.RLock()
	verified = s.stateVerifiedHeight
	s.mu.RUnlock()
	if verified == 10 {
		t.Fatalf("stateVerifiedHeight = %d after a data-phase abort; incomplete state must not remain trusted", verified)
	}
	if _, _, ok := p.bs.SnapPivotMarker(); ok {
		t.Fatal("pivot marker present after a data-phase abort")
	}
}

// TestRun10_SnapStateTrustPromotedAfterDataPhase verifies the positive path:
// once every wanted bytecode item has been verified and imported, the verified
// floor is lifted, the durable marker is written, and the import ledger is
// promoted.
func TestRun10_SnapStateTrustPromotedAfterDataPhase(t *testing.T) {
	p, hash, root, code := r10_stageCodeAccount(t)
	s := p.s
	peer := p2p.PeerID("data-phase-peer")

	s.mu.Lock()
	s.snapServerChosen = true
	s.snapServerPeer = peer
	s.mu.Unlock()

	s.HandleSnapBytecodeResponse(peer, &p2p.SnapBytecodeResponse{
		BlockHeight: 10,
		Entries:     []p2p.SnapBytecodeEntry{{Hash: hash, Code: code}},
	})

	s.mu.RLock()
	verified := s.stateVerifiedHeight
	phase := s.snapDataPhase
	s.mu.RUnlock()
	if phase {
		t.Fatal("data phase should be complete after the only wanted code hash was verified")
	}
	if verified != 10 {
		t.Fatalf("stateVerifiedHeight = %d, want 10 after data phase completion", verified)
	}
	markerH, markerRoot, ok := p.bs.SnapPivotMarker()
	if !ok {
		t.Fatal("pivot marker missing after a completed data phase")
	}
	if markerH != 10 || markerRoot != root {
		t.Fatalf("unexpected pivot marker height=%d root=%x (want height=10 root=%x)", markerH, markerRoot[:8], root[:8])
	}
	if err := p.sdb.ClearSnapImport(); err == nil {
		t.Fatal("completed session ledger was not promoted")
	}
}
