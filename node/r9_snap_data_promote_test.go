// Quantaureum Node source, version 1.0.0.
package node

import (
	"testing"

	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// TestRun09_SnapDataPhasePromotesImportLedger verifies the run-09 fix: once
// the post-account bytecode/storage data phase completes successfully, the
// verified code/storage keys must be promoted out of the snap import ledger so
// a later failed snap session's ClearSnapImport cannot delete canonical state.
func TestRun09_SnapDataPhasePromotesImportLedger(t *testing.T) {
	memDB := db.NewMemDB()
	sdb := state.NewStateDB(memDB)
	// The account phase was already promoted after the pivot marker.
	sdb.PromoteSnapImport()

	code := []byte{0x60, 0x00, 0x60, 0x00, 0xf3}
	hash := types.Keccak256Hash(code)
	if err := sdb.ImportCode(hash, code); err != nil {
		t.Fatalf("ImportCode: %v", err)
	}

	peer := p2p.PeerID("data-phase-peer")
	s := &Syncer{
		stateDB:           sdb,
		snapDataPhase:     true,
		snapServerChosen:  true,
		snapServerPeer:    peer,
		snapTargetBlock:   5,
		snapCodeWanted:    map[types.Hash]bool{hash: true},
		snapStorageWanted: map[types.Address]bool{},
	}
	resp := &p2p.SnapBytecodeResponse{
		BlockHeight: 5,
		Entries:     []p2p.SnapBytecodeEntry{{Hash: hash, Code: code}},
	}
	s.HandleSnapBytecodeResponse(peer, resp)

	s.mu.RLock()
	stillPhase := s.snapDataPhase
	s.mu.RUnlock()
	if stillPhase {
		t.Fatal("data phase should be finished after the only wanted code hash was imported")
	}
	if err := sdb.ClearSnapImport(); err == nil {
		t.Fatal("completed data-phase ledger was not promoted: a later ClearSnapImport would delete verified code/storage")
	}
	if got, err := sdb.GetCodeByHash(hash); err != nil || len(got) != len(code) {
		t.Fatalf("verified code was removed by ClearSnapImport: err=%v len=%d", err, len(got))
	}
}
