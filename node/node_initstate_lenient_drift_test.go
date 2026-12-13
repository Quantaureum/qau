// Quantaureum Node source, version 1.0.0.
// Package node — VOXY-R2-LENIENT-BOOT tests. Under StateRootLenient (R97g,
// follower posture) the F8 restart gate's M4-class derivation-drift arm
// (persisted root != anchor header root) must tolerate the drift the same
// way the runtime live check does: log loudly, count it, keep the state.
// Strict nodes (StateRootLenient=false) keep the fail-closed wipe.
package node

import (
	"path/filepath"
	"testing"

	"github.com/quantaureum/qau/types"
)

// lenientDrift_newConfig builds the provenance-test config with StateRootLenient
// set to the requested posture.
func lenientDrift_newConfig(t *testing.T, lenient bool) *Config {
	t.Helper()
	cfg := provenance_newConfig(t)
	cfg.DataDir = filepath.Join(t.TempDir(), "qau-lenient-drift")
	cfg.StateRootLenient = lenient
	return cfg
}

// lenientDrift_seedDriftedState boots once, seeds a continuous header chain
// whose roots the local state cannot reproduce, commits the state at the
// anchor height, and closes the handles — the restart reaches the F8 gate
// with the drift shape.
func lenientDrift_seedDriftedState(t *testing.T, n *Node) (poison types.Address) {
	t.Helper()
	provenance_boot(t, n)
	// A continuous chain 1..5 whose headers carry a root the local state
	// cannot reproduce (M4-class derivation drift: self-consistent state,
	// non-canonical root).
	provenance_seedChain(t, n, 5, types.Hash{0xDE})
	poison = types.BytesToAddress([]byte{0xA5})
	n.stateDB.SetNonce(poison, 51)
	if _, err := n.stateDB.CommitWithBlock(5); err != nil {
		t.Fatalf("CommitWithBlock(5): %v", err)
	}
	provenance_close(n)
	return poison
}

// Lenient follower: the drift arm must NOT wipe. The state survives (the
// poison account stays), genesis is not re-applied, no full-sync reset is
// forced, and the drift is counted and reported.
func TestInitState_LenientDriftKeepsStateAndCounts(t *testing.T) {
	n, err := NewNode(lenientDrift_newConfig(t, true))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	poison := lenientDrift_seedDriftedState(t, n)

	provenance_boot(t, n)

	if n.forceFullSyncAfterStateReset {
		t.Fatal("lenient mode must not wipe/force full sync on a derivation drift")
	}
	if !n.stateAlreadyPersisted {
		t.Fatal("lenient mode must keep the state-already-persisted boot path")
	}
	if got := n.stateDB.GetNonce(poison); got != 51 {
		t.Fatalf("lenient mode must keep the drifted state: poison nonce=%d, want 51", got)
	}
	if got := n.StateProvenanceDriftTotal(); got != 1 {
		t.Fatalf("StateProvenanceDriftTotal = %d, want 1 (the tolerated boot drift)", got)
	}
	if !n.stateDB.Exist(provenance_allocAddr) {
		t.Fatal("lenient mode must not re-apply genesis over a kept state")
	}
}

// Strict node (StateRootLenient=false): the same drift shape keeps the
// fail-closed behavior — wipe, forced full sync, genesis re-applied.
func TestInitState_StrictDriftStillWipes(t *testing.T) {
	n, err := NewNode(lenientDrift_newConfig(t, false))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	poison := lenientDrift_seedDriftedState(t, n)

	provenance_boot(t, n)

	if !n.forceFullSyncAfterStateReset {
		t.Fatal("strict mode must wipe the drift and force full sync")
	}
	if n.stateAlreadyPersisted {
		t.Fatal("strict mode must re-apply genesis, not keep the wiped state")
	}
	if got := n.stateDB.GetNonce(poison); got != 0 {
		t.Fatalf("strict mode must not keep the drifted state: poison nonce=%d", got)
	}
	if got := n.StateProvenanceDriftTotal(); got != 0 {
		t.Fatalf("strict mode must not count tolerated drifts, got %d", got)
	}
}

// The lenient tolerance covers ONLY the derivation-drift arm. A lenient
// node with a structurally unprovable state (committed height the store
// cannot continuously cover — an alien-state shape, not M4 drift) still
// wipes.
func TestInitState_LenientUnprovableHeightStillWipes(t *testing.T) {
	n, err := NewNode(lenientDrift_newConfig(t, true))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	poison := types.BytesToAddress([]byte{0xA6})
	n.stateDB.SetNonce(poison, 51)
	// No blocks above genesis are ever stored: the store cannot prove
	// height 5 (the tip < lch arm, not the drift arm).
	if _, err := n.stateDB.CommitWithBlock(5); err != nil {
		t.Fatalf("CommitWithBlock(5): %v", err)
	}

	provenance_close(n)
	provenance_boot(t, n)

	if !n.forceFullSyncAfterStateReset {
		t.Fatal("lenient mode must still wipe a structurally unprovable state")
	}
	if got := n.stateDB.GetNonce(poison); got != 0 {
		t.Fatalf("lenient mode must not keep an unprovable state: poison nonce=%d", got)
	}
	if got := n.StateProvenanceDriftTotal(); got != 0 {
		t.Fatalf("the unprovable-height wipe must not count as tolerated drift, got %d", got)
	}
}
