// Quantaureum Node source, version 1.0.0.
package node

// run-15 audit regression tests:
// qau/wallet-tss/reshare-fold-delta-missing-source-anchor-binding.
//
// The remove-rotation runner must only accept a fold delta from the anchor the
// plan assigned to that target group, and only with the planned source group.

import (
	"testing"

	"github.com/quantaureum/qau/wallet/tss/protocol"
	"github.com/quantaureum/qau/wallet/tss/protocol/dilithium3v1"
)

func run15ReshareRunnerFixture(t *testing.T) (*dilithium3v1.ReshareRotationPlan, map[dilithium3v1.RSSGroupMask]dilithium3v1.RSSComponent, *tdilithium3ReshareRemoveRunner) {
	t.Helper()
	const leaver = uint8(2)
	plan, err := dilithium3v1.PlanReshareRotation(7, 6, leaver)
	if err != nil {
		t.Fatal(err)
	}
	all := testReshareNodeComponents(t, 7)
	next := protocol.CommitteeID{
		Version:      8,
		Threshold:    4,
		Participants: []uint32{101, 102, 104, 105, 106, 107},
	}
	// Old position 3 maps to new position 2 (leaver 2).
	runner, err := newTDilithium3ReshareRemoveRunner(plan, testReshareNodeLocalShare(t, all, 3), next, testReshareNodeTranscript)
	if err != nil {
		t.Fatal(err)
	}
	return plan, all, runner
}

func run15FirstPendingFold(t *testing.T, plan *dilithium3v1.ReshareRotationPlan, newPosition uint8) dilithium3v1.ReshareFoldAssignment {
	t.Helper()
	for _, fold := range plan.FoldAssignments {
		if !fold.Target.Contains(newPosition) {
			continue
		}
		if fold.AnchorPosition == 3 {
			continue // self-anchored: no pending delivery
		}
		return fold
	}
	t.Fatal("fixture invariant: expected a pending fold assignment")
	return dilithium3v1.ReshareFoldAssignment{}
}

func TestRun15ReshareRunnerRejectsWrongAnchor(t *testing.T) {
	const leaver = uint8(2)
	plan, all, runner := run15ReshareRunnerFixture(t)
	fold := run15FirstPendingFold(t, plan, 2)
	assigned := fold.AnchorPosition
	if assigned > leaver {
		assigned--
	}
	wrong := (assigned + 1) % 6
	if wrong == assigned {
		wrong = (assigned + 2) % 6
	}
	delivery := tdilithium3ReshareDeltaDelivery{
		RecipientPosition: 2,
		AnchorPosition:    wrong,
		Delta: dilithium3v1.ReshareFoldDelta{
			Source:    fold.Source,
			Target:    fold.Target,
			Component: all[fold.Source],
		},
	}
	if err := runner.Receive(delivery); err == nil {
		t.Fatal("runner accepted a fold delta from an anchor not assigned by the plan")
	}
}

func TestRun15ReshareRunnerRejectsWrongSource(t *testing.T) {
	const leaver = uint8(2)
	plan, all, runner := run15ReshareRunnerFixture(t)
	fold := run15FirstPendingFold(t, plan, 2)
	assigned := fold.AnchorPosition
	if assigned > leaver {
		assigned--
	}
	var substitute dilithium3v1.RSSGroupMask
	found := false
	for group := range all {
		if group != fold.Source && group != fold.Target && group.Contains(2) {
			substitute = group
			found = true
			break
		}
	}
	if !found {
		t.Fatal("fixture invariant: expected an alternate source group")
	}
	delivery := tdilithium3ReshareDeltaDelivery{
		RecipientPosition: 2,
		AnchorPosition:    assigned,
		Delta: dilithium3v1.ReshareFoldDelta{
			Source:    substitute,
			Target:    fold.Target,
			Component: all[substitute],
		},
	}
	if err := runner.Receive(delivery); err == nil {
		t.Fatal("runner accepted a fold delta whose source group differs from the planned fold source")
	}
}
