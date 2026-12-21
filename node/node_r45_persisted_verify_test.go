// Quantaureum Node source, version 1.0.0.
// Package node — regression tests for the R45-STATE-PERSIST-FIX restart
// branch (todo #19). When a node boots with state loaded from persistent
// storage, replayBlocksToRestoreState is skipped to avoid double-applying
// transactions, so nothing marks the state verified: the producer then loops
// forever on "Sync done but state not verified yet". The boot must mark the
// persisted state verified up to the continuous tip when the tip header
// corroborates it (root match), or when the operator has declared header
// roots untrusted (replayTrustMode=self) and the execution state provably
// covers the tip — and must stay fail-closed otherwise.
package node

import (
	"strings"
	"testing"

	"github.com/quantaureum/qau/types"
)

// TestR45_PersistedVerifyDecisionMatrix pins the four outcomes of
// decidePersistedStateVerify. Root match verifies; the self-mode branch is
// fail-closed on the committed height; everything else defers to rebuildState.
func TestR45_PersistedVerifyDecisionMatrix(t *testing.T) {
	root := types.Hash{0xAA}
	other := types.Hash{0xBB}
	const tip = uint64(5)

	cases := []struct {
		name      string
		computed  types.Hash
		tipRoot   types.Hash
		tipLoaded bool
		mode      string
		lastCmtd  uint64
		want      persistedVerifyDecision
	}{
		{"root match verifies without replay", root, root, true, "none", 0, persistedVerifyRootMatch},
		{"self mode trusts when the state covers the tip", other, root, true, "self", tip, persistedVerifySelfModeTrust},
		{"self mode refuses a state left mid-replay", other, root, true, "self", tip - 1, persistedVerifyDeferredRebuild},
		{"mismatch under normal trust defers to rebuild", other, root, true, "none", tip, persistedVerifyDeferredRebuild},
		{"missing tip block defers regardless of roots", root, root, false, "none", tip, persistedVerifyNoTipBlock},
		{"self mode cannot rescue a missing tip block", root, root, false, "self", tip, persistedVerifyNoTipBlock},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decidePersistedStateVerify(tc.computed, tc.tipRoot, tc.tipLoaded, tc.mode, tc.lastCmtd, tip)
			if got != tc.want {
				t.Fatalf("decision = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestR45_PersistedVerifyOnRealRestart boots a node twice on one data
// directory with a healthy persisted shape (committed root == the anchor
// header's root, continuous chain 1..5) and checks the extracted decision
// reproduces the root-match outcome against the real stores.
func TestR45_PersistedVerifyOnRealRestart(t *testing.T) {
	n, err := NewNode(provenance_newConfig(t))
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer provenance_close(n)

	provenance_boot(t, n)
	poison := types.BytesToAddress([]byte{0xA5})
	n.stateDB.SetNonce(poison, 51)
	if _, err := n.stateDB.CommitWithBlock(5); err != nil {
		t.Fatalf("CommitWithBlock(5): %v", err)
	}
	anchorRoot := n.stateDB.Root()
	provenance_seedChain(t, n, 5, anchorRoot)

	// Restart on the same data directory: stateAlreadyPersisted=true, replay
	// skipped, and the tip block corroborates the persisted root.
	provenance_close(n)
	provenance_boot(t, n)

	if !n.stateAlreadyPersisted {
		t.Fatal("precondition: the restart must take the persisted-state path")
	}
	tipBlk, tipErr := n.blockStore.GetBlockByHeight(5)
	if tipErr != nil || tipBlk == nil {
		t.Fatalf("tip block: %v", tipErr)
	}
	computedRoot := n.stateDB.Root()
	got := decidePersistedStateVerify(computedRoot, tipBlk.Header.StateRoot, true, n.config.ReplayTrustMode, n.stateDB.LastCommittedHeight(), 5)
	if got != persistedVerifyRootMatch {
		t.Fatalf("healthy persisted restart decided %d, want rootMatch (computed=%x tip=%x)",
			got, computedRoot[:8], tipBlk.Header.StateRoot[:8])
	}
	if n.stateDB.GetNonce(poison) != 51 {
		t.Fatalf("persisted state was mutated: poison nonce=%d", n.stateDB.GetNonce(poison))
	}
}

// TestR45_StartServicesUsesTheExtractedDecision pins the wiring: the restart
// branch in startServices must go through decidePersistedStateVerify, so a
// future edit cannot silently drop the verified-marking (the original
// producer-starvation bug) or the fail-closed guards.
func TestR45_StartServicesUsesTheExtractedDecision(t *testing.T) {
	body := nodeFuncBody(t, "node.go", "startServices")

	if !strings.Contains(body, "decidePersistedStateVerify(") {
		t.Fatal("startServices() no longer routes the persisted-state restart through decidePersistedStateVerify — the R45 producer-starvation fix lost its guard")
	}
	if !strings.Contains(body, "MarkStateVerified") {
		t.Fatal("startServices() no longer marks the persisted state verified on the corroborated path")
	}
	if !strings.Contains(body, "persistedVerifyDeferredRebuild") {
		t.Fatal("startServices() lost the fail-closed deferred-rebuild outcome")
	}
}
