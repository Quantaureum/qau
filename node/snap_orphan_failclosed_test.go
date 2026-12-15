// Quantaureum Node source, version 1.0.0.
// Package node — regression tests for the snap import-orphan defect chain
// (F1/F2). An aborted snap session (hard cap breach, truncated state export,
// truncated storage export) used to leave its durably imported keys in the
// state DB while the next BeginSnapImport reset the in-memory ledger, so no
// later ClearSnapImport could ever remove them: the pivot-era accounts then
// poisoned every replayed block (nonce walls at the first state-touched
// transaction) and survived restarts, because an aborted import never writes
// a snap pivot marker. The fix gives every abort the same fail-closed tail as
// the R111B/R58 paths (discard tracked imports + force full sync) and moves
// the ledger reset to the one safe point where the imported state has just
// been durably provenanced (R62 marker success).
package node

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantaureum/qau/p2p"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// snapOrphan_stageSession stages a live snap session from a fixed pinned
// server peer, the shape every HandleSnap*Response abort path requires.
func snapOrphan_stageSession(s *Syncer, peer p2p.PeerID) {
	s.mu.Lock()
	s.snapSyncing = true
	s.snapServerChosen = true
	s.snapServerPeer = peer
	// Audit 2026-12-15: storage/bytecode handlers now require the active
	// post-account data phase.
	s.snapDataPhase = true
	s.mu.Unlock()
}

// snapOrphan_assertAborted pins the shared abort contract: the session is
// over, full sync is forced (checkSync can never re-trigger snap for this
// gap), and the import ledger was emptied by the abort path itself — a
// follow-up ClearSnapImport finds nothing to discard and must fail loudly
// instead of reporting a phantom discard.
func snapOrphan_assertAborted(t *testing.T, s *Syncer, sdb *state.StateDB) {
	t.Helper()
	s.mu.RLock()
	stillSyncing := s.snapSyncing
	s.mu.RUnlock()
	if stillSyncing {
		t.Fatal("snap session must be aborted")
	}
	if atomic.LoadInt32(&s.fullSyncMode) != 1 {
		t.Fatal("full sync mode must be forced so checkSync cannot re-trigger snap")
	}
	if err := sdb.ClearSnapImport(); err == nil {
		t.Fatal("the abort path must have emptied the import ledger (discard executed); a follow-up ClearSnapImport must find nothing left")
	}
}

// F1 abort path 1: the AUDIT H-12 hard account cap.
func TestSnapStateResponse_HardCapAbortDiscardsImportsAndForcesFullSync(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	s := p.s

	// Durable imports already tracked before the abort (cross-session shape:
	// this session's buffer plus anything an earlier unclean session left).
	tracked := types.BytesToAddress([]byte{0x61})
	if err := p.sdb.ImportAccount(tracked, []byte("pivot-era-account")); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}

	peer := p2p.PeerID("cap-abort-peer")
	snapOrphan_stageSession(s, peer)
	if atomic.LoadInt32(&s.fullSyncMode) == 1 {
		t.Fatal("precondition: full sync mode must be off")
	}

	// Fill the buffer to the hard cap so the next fresh account breaches it.
	s.mu.Lock()
	s.snapAccounts = make(map[types.Address][]byte, maxSnapAccounts)
	for i := 0; i < maxSnapAccounts; i++ {
		var addr types.Address
		addr[0] = byte(i >> 16)
		addr[1] = byte(i >> 8)
		addr[2] = byte(i)
		s.snapAccounts[addr] = nil
	}
	s.mu.Unlock()

	resp := &p2p.SnapStateResponse{
		Accounts: []p2p.SnapAccountData{{Address: types.BytesToAddress([]byte{0xFE}), Account: []byte("breaching-account")}},
	}
	s.HandleSnapStateResponse(peer, resp)

	snapOrphan_assertAborted(t, s, p.sdb)
}

// F1 abort path 2: the pinned server truncated the state export.
func TestSnapStateResponse_TruncatedExportAbortDiscardsImportsAndForcesFullSync(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	s := p.s

	tracked := types.BytesToAddress([]byte{0x62})
	if err := p.sdb.ImportAccount(tracked, []byte("pivot-era-account")); err != nil {
		t.Fatalf("ImportAccount: %v", err)
	}

	peer := p2p.PeerID("truncated-state-peer")
	snapOrphan_stageSession(s, peer)
	if atomic.LoadInt32(&s.fullSyncMode) == 1 {
		t.Fatal("precondition: full sync mode must be off")
	}

	resp := &p2p.SnapStateResponse{Truncated: true}
	s.HandleSnapStateResponse(peer, resp)

	snapOrphan_assertAborted(t, s, p.sdb)
}

// F1 abort path 3: the pinned server truncated a storage export (the
// post-account-phase truncation with no downstream root verification).
func TestSnapStorageResponse_TruncatedExportAbortDiscardsImportsAndForcesFullSync(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	s := p.s

	// The account-phase imports were promoted (ledger forgotten at marker
	// time); the storage phase's durable writes are the tracked surface this
	// abort must discard.
	acc := types.BytesToAddress([]byte{0x63})
	if err := p.sdb.ImportStorage(acc, types.Hash{0x07}, types.Hash{0x09}); err != nil {
		t.Fatalf("ImportStorage: %v", err)
	}

	peer := p2p.PeerID("truncated-storage-peer")
	snapOrphan_stageSession(s, peer)
	s.mu.Lock()
	s.snapStorageWanted = map[types.Address]bool{acc: true}
	s.mu.Unlock()
	if atomic.LoadInt32(&s.fullSyncMode) == 1 {
		t.Fatal("precondition: full sync mode must be off")
	}

	var acctHash types.Hash
	copy(acctHash[12:32], acc[:])
	resp := &p2p.SnapStorageResponse{AccountHash: acctHash, Truncated: true}
	s.HandleSnapStorageResponse(peer, resp)

	snapOrphan_assertAborted(t, s, p.sdb)
}

// F2: the success path promotes the ledger. Once the import is root-verified
// AND the pivot marker is on disk, the imported keys are canonical state: the
// session must forget its ledger so no later ClearSnapImport can ever delete
// verified state (and the follow-up discard fails loudly on the empty ledger).
func TestCompleteSnapSync_SuccessPromotesLedgerAfterMarker(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	addr, accData := pivotMarker_testAccount(t)
	root := pivotMarker_verifiedRoot(t, addr, accData)
	blocks := pivotMarker_chainWithRoot(t, p, 2, root)

	p.stageSnapSession(t, 2, blocks[1].Header)

	if _, _, ok := p.bs.SnapPivotMarker(); !ok {
		t.Fatal("precondition: the success path must persist the pivot marker")
	}
	if err := p.sdb.ClearSnapImport(); err == nil {
		t.Fatal("a verified+provenanced session must have forgotten its import ledger (promoted); a later discard must not be able to delete canonical state")
	}
}

// snapOrphan_waitFor polls an asynchronously-set condition with a deadline
// (the F6 escalation runs in its own goroutine).
func snapOrphan_waitFor(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// F6: the M4-F6 breaker trip must auto-escalate instead of silently
// dead-ending in the entry blacklist. Without a node-level heal installed,
// the failed rebuild falls back to forcing full sync.
func TestStateRootBreaker_TripAutoEscalatesToFullSyncFallback(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	s := p.s
	s.mu.Lock()
	s.currentHeight = 0
	s.startHeight = 0
	s.mu.Unlock()
	if atomic.LoadInt32(&s.fullSyncMode) == 1 {
		t.Fatal("precondition: full sync mode must be off")
	}

	for i := 0; i < maxStateRootRetriesPerHeight; i++ {
		s.noteStateRootRetry(5)
	}
	if !s.IsStateRootRetryExhausted(5) {
		t.Fatal("precondition: the breaker must trip after the retry budget")
	}
	// Empty store: rebuildState(0, 0) fails -> fallback forces full sync.
	snapOrphan_waitFor(t, "the escalation fallback forcing full sync", func() bool {
		return atomic.LoadInt32(&s.fullSyncMode) == 1
	})
}

// F6: the escalation is one-shot per height per process — a second trip at
// the same height must not re-run the heal (it would only churn CPU behind
// the same wedge), while a different height escalates normally.
func TestStateRootBreaker_EscalationIsOneShotPerHeight(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	s := p.s
	s.mu.Lock()
	s.currentHeight = 0
	s.startHeight = 0
	s.mu.Unlock()
	var escalations int32
	s.SetOnStateRebuildFailedAfterBreaker(func(height uint64, attempts int) {
		atomic.AddInt32(&escalations, 1)
	})

	for i := 0; i < maxStateRootRetriesPerHeight; i++ {
		s.noteStateRootRetry(5)
	}
	snapOrphan_waitFor(t, "the first escalation", func() bool {
		return atomic.LoadInt32(&escalations) == 1
	})

	// Re-arm the same height and trip again: no second escalation.
	s.resetStateRootRetry()
	for i := 0; i < maxStateRootRetriesPerHeight; i++ {
		s.noteStateRootRetry(5)
	}
	if !s.IsStateRootRetryExhausted(5) {
		t.Fatal("precondition: the breaker must trip again after re-arming")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&escalations) != 1 {
			t.Fatal("the escalation must be one-shot per height: second trip re-ran it")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A different height escalates normally.
	for i := 0; i < maxStateRootRetriesPerHeight; i++ {
		s.noteStateRootRetry(6)
	}
	snapOrphan_waitFor(t, "the escalation for the second height", func() bool {
		return atomic.LoadInt32(&escalations) == 2
	})
}

// F6: a rebuild that VERIFIES (here: the verified height already covers the
// chain, so rebuildState reports verified without re-applying) releases the
// blacklisted height with a fresh retry budget — the silent dead-end is over.
func TestStateRootBreaker_EscalationSuccessReleasesBlacklist(t *testing.T) {
	p := pivotMarker_newIncidentShape(t)
	s := p.s
	s.mu.Lock()
	s.currentHeight = 2
	s.startHeight = 0
	s.stateVerifiedHeight = 2
	s.mu.Unlock()
	// The committed-height anchor must agree with the verified baseline so
	// rebuildState's baseline reconciliation reports "nothing to rebuild"
	// (state claims verified coverage) — the cheap verifiable-rebuild shape.
	if _, err := p.sdb.CommitWithBlock(2); err != nil {
		t.Fatalf("CommitWithBlock: %v", err)
	}

	for i := 0; i < maxStateRootRetriesPerHeight; i++ {
		s.noteStateRootRetry(5)
	}
	if !s.IsStateRootRetryExhausted(5) {
		t.Fatal("precondition: the breaker must trip")
	}
	snapOrphan_waitFor(t, "the blacklist release after the verified rebuild", func() bool {
		return !s.IsStateRootRetryExhausted(5)
	})
}
