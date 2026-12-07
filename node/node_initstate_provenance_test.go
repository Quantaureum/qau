// Quantaureum Node source, version 1.0.0.
// Package node — boot-time provenance reconciliation tests (F3+F8). A
// persisted state that carries no durable proof of what it represents (snap
// import orphans with the ledger lost, or a state whose committed root is a
// root the canonical chain never had) used to pass the "state already
// persisted" trust check and poison every replayed block after restart. The
// reconciliation now wipes such a state at boot and lets genesis restart a
// clean from-genesis full replay; healthy shapes (continuous tip with a
// verifying root, a pivot marker, a mid-sync store) are untouched.
package node

import (
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// provenance_allocAddr is the fixed genesis allocation account every test
// boots with — the hasState provenance check looks genesis allocations up in
// the persisted state, so the dev genesis (which carries none) is amended
// with one real allocation at boot.
var provenance_allocAddr = types.BytesToAddress([]byte{0x11})

func provenance_newConfig(t *testing.T) *Config {
	t.Helper()
	cfg := &Config{
		Name:      "test-provenance",
		DataDir:   filepath.Join(t.TempDir(), "qau-prov"),
		NetworkID: DevnetNetworkID,
		DevMode:   true,
	}
	cfg.KeyRotation.BackupDir = filepath.Join(cfg.DataDir, "keys", "backup")
	cfg.TLSCertRotation.BackupDir = filepath.Join(cfg.DataDir, "certs", "backup")
	return cfg
}

// provenance_boot drives one boot on the node's data directory. Calling it
// twice on the same Node (after closing the DB handles) is the restart shape.
func provenance_boot(t *testing.T, n *Node) {
	t.Helper()
	if err := n.initDataDir(); err != nil {
		t.Fatalf("initDataDir: %v", err)
	}
	if err := n.initDatabase(); err != nil {
		t.Fatalf("initDatabase: %v", err)
	}
	if err := n.loadGenesis(); err != nil {
		t.Fatalf("loadGenesis: %v", err)
	}
	// The dev genesis carries no allocations; give the boot one real
	// allocation so the hasState provenance check has a genesis account to
	// look for (the production networks' genesis files all carry allocs).
	n.genesis = DevGenesis()
	n.genesis.Alloc = map[string]GenesisAccount{
		hex.EncodeToString(provenance_allocAddr[:]): {Balance: "1234500000000000000"},
	}
	if err := n.initState(); err != nil {
		t.Fatalf("initState: %v", err)
	}
}

// provenance_close releases the DB handles; safe to call repeatedly.
func provenance_close(n *Node) {
	if n == nil {
		return
	}
	if n.stateDB != nil {
		_ = n.stateDB.Close()
		n.stateDB = nil
	}
	if n.blockStore != nil {
		_ = n.blockStore.Close()
		n.blockStore = nil
	}
}

// provenance_seedChain extends the boot's own genesis with count header-only
// blocks, every header carrying the given state root.
func provenance_seedChain(t *testing.T, n *Node, count int, root types.Hash) {
	t.Helper()
	genesisBlk, err := n.blockStore.GetBlockByHeight(0)
	if err != nil || genesisBlk == nil || genesisBlk.Header == nil {
		t.Fatalf("stored genesis missing: %v", err)
	}
	prev := genesisBlk.Header
	for i := 1; i <= count; i++ {
		hdr := r38p1_08_makeValidChildHeader(prev)
		hdr.Signature = make([]byte, 3293)
		hdr.StateRoot = root
		hdr.ReceiptRoot = types.Hash{0xBB}
		if err := n.blockStore.PutBlock(&encoding.Block{Header: hdr, Transactions: nil}); err != nil {
			t.Fatalf("seed block %d: %v", i, err)
		}
		prev = hdr
	}
}

// F3: a state with the fresh signature (continuous tip still at genesis, no
// pivot marker, no committed-height anchor) is unverifiable leftovers — the
// boot must wipe it, re-apply genesis, and force full sync.
func TestInitState_UnprovenancedStateWipedForFullReplay(t *testing.T) {
	n, err := NewNode(provenance_newConfig(t))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	poison := types.BytesToAddress([]byte{0xA0})
	n.stateDB.SetNonce(poison, 51)
	if _, err := n.stateDB.Commit(); err != nil {
		t.Fatalf("poison commit: %v", err)
	}
	if n.stateDB.LastCommittedHeight() != 0 {
		t.Fatal("precondition: a plain commit must not create a committed-height anchor")
	}

	// Restart on the same data directory: the poisoned state survives on
	// disk and reaches the hasState check.
	provenance_close(n)
	provenance_boot(t, n)

	if !n.forceFullSyncAfterStateReset {
		t.Fatal("fresh-signature state must force full sync for the from-genesis replay")
	}
	if n.stateAlreadyPersisted {
		t.Fatal("genesis must be re-applied, not skipped")
	}
	if got := n.stateDB.GetNonce(poison); got != 0 {
		t.Fatalf("pivot-era account survived the boot wipe: nonce=%d", got)
	}
	if !n.stateDB.Exist(provenance_allocAddr) {
		t.Fatal("genesis allocations must be re-applied after the wipe")
	}
}

// F8 (consistency arm): a state that claims a committed height the block
// store cannot continuously cover has no provable provenance — wipe.
func TestInitState_CommittedHeightBeyondStoreTipWiped(t *testing.T) {
	n, err := NewNode(provenance_newConfig(t))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	poison := types.BytesToAddress([]byte{0xA1})
	n.stateDB.SetNonce(poison, 51)
	// No blocks above genesis are ever stored: the store cannot prove
	// height 5.
	if _, err := n.stateDB.CommitWithBlock(5); err != nil {
		t.Fatalf("CommitWithBlock(5): %v", err)
	}

	provenance_close(n)
	provenance_boot(t, n)

	if !n.forceFullSyncAfterStateReset {
		t.Fatal("a committed height the store cannot prove must force full sync")
	}
	if got := n.stateDB.GetNonce(poison); got != 0 {
		t.Fatalf("the unverifiable state survived the boot wipe: nonce=%d", got)
	}
}

// F8 (canonical-root arm): a state whose committed root is not the root the
// anchor block carries is alien content — replaying over it wedges the node
// on nonce walls. The boot must wipe it.
func TestInitState_AlienStateRootAtAnchorWiped(t *testing.T) {
	n, err := NewNode(provenance_newConfig(t))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	// A continuous chain 1..5 whose headers carry a root the local state
	// cannot reproduce (the alien-state shape: self-consistent state, wrong
	// root relative to the canonical chain).
	provenance_seedChain(t, n, 5, types.Hash{0xDE})

	poison := types.BytesToAddress([]byte{0xA2})
	n.stateDB.SetNonce(poison, 51)
	if _, err := n.stateDB.CommitWithBlock(5); err != nil {
		t.Fatalf("CommitWithBlock(5): %v", err)
	}

	provenance_close(n)
	provenance_boot(t, n)

	if !n.forceFullSyncAfterStateReset {
		t.Fatal("an alien state root at the anchor height must force full sync")
	}
	if got := n.stateDB.GetNonce(poison); got != 0 {
		t.Fatalf("the alien state survived the boot wipe: nonce=%d", got)
	}
}

// F8 (healthy shape): a state whose committed root IS the root the anchor
// block carries must survive the boot untouched — no wipe, no forced full
// sync, genesis not re-applied.
func TestInitState_VerifyingStateSurvivesBoot(t *testing.T) {
	n, err := NewNode(provenance_newConfig(t))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	poison := types.BytesToAddress([]byte{0xA3})
	n.stateDB.SetNonce(poison, 51)
	if _, err := n.stateDB.CommitWithBlock(5); err != nil {
		t.Fatalf("CommitWithBlock(5): %v", err)
	}
	anchorRoot := n.stateDB.Root()

	// The chain's headers carry the state's own committed root (the healthy
	// shape: the apply/commit path verified against the same headers).
	provenance_seedChain(t, n, 5, anchorRoot)

	provenance_close(n)
	provenance_boot(t, n)

	if n.forceFullSyncAfterStateReset {
		t.Fatal("a state that reproduces the canonical anchor root must not be wiped")
	}
	if !n.stateAlreadyPersisted {
		t.Fatal("a verified state must keep the state-already-persisted boot path")
	}
	if got := n.stateDB.GetNonce(poison); got != 51 {
		t.Fatalf("healthy state was mutated at boot: poison nonce=%d", got)
	}
}

// F3 (marker escape hatch): a state covered by a snap pivot marker must not
// be wiped even though the F3/F8 branches are in play.
func TestInitState_MarkerCoveredStateSurvivesBoot(t *testing.T) {
	n, err := NewNode(provenance_newConfig(t))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	poison := types.BytesToAddress([]byte{0xA4})
	n.stateDB.SetNonce(poison, 51)
	if _, err := n.stateDB.CommitWithBlock(2); err != nil {
		t.Fatalf("CommitWithBlock(2): %v", err)
	}
	// A continuous chain 1..2 and a marker at its tip: the marker
	// reconciliation's committed-height path covers the state.
	provenance_seedChain(t, n, 2, types.Hash{0xCC})
	if err := n.blockStore.PutSnapPivotMarker(2, types.Hash{0xCC}); err != nil {
		t.Fatalf("PutSnapPivotMarker: %v", err)
	}

	provenance_close(n)
	provenance_boot(t, n)

	if n.forceFullSyncAfterStateReset {
		t.Fatal("a marker-covered state must not be wiped by the F3/F8 reconciliation")
	}
	if !n.stateAlreadyPersisted {
		t.Fatal("a marker-covered state must keep the state-already-persisted boot path")
	}
	if got := n.stateDB.GetNonce(poison); got != 51 {
		t.Fatalf("marker-covered state was mutated at boot: poison nonce=%d", got)
	}
}
