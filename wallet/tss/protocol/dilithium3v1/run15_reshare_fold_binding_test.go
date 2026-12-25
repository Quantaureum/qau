// Quantaureum Node source, version 1.0.0.
package dilithium3v1

// run-15 audit regression tests:
// qau/wallet-tss/reshare-fold-delta-missing-source-anchor-binding.
//
// AssembleLocalComponents must bind every incoming ReshareFoldDelta to the
// plan's fold assignment: a delta's Source group is fixed by the plan for its
// Target, so a malicious committee member cannot substitute an arbitrary
// component for a planned fold target.

import "testing"

func TestRun15ReshareAssembleRejectsSubstitutedDeltaSource(t *testing.T) {
	const oldSize, newSize = 7, 6
	const leaver = uint8(3)
	all := testReshareComponents(t, oldSize)
	plan, err := PlanReshareRotation(oldSize, newSize, leaver)
	if err != nil {
		t.Fatal(err)
	}
	localViews := make([]map[RSSGroupMask]RSSComponent, oldSize)
	for position := uint8(0); position < oldSize; position++ {
		localViews[position] = make(map[RSSGroupMask]RSSComponent)
		for group, component := range all {
			if group.Contains(position) {
				localViews[position][group] = component
			}
		}
	}

	// Pick a fold assignment and the lowest new-committee member of its target.
	fold := plan.FoldAssignments[0]
	newPosition := uint8(0)
	for position := uint8(0); position < newSize; position++ {
		if fold.Target.Contains(position) {
			newPosition = position
			break
		}
	}
	oldPosition := newPosition
	if newPosition >= leaver {
		oldPosition++
	}

	// Build the honest delta set for this position, then replace the delta for
	// the chosen target with one carrying a DIFFERENT source group.
	deltas := make([]ReshareFoldDelta, 0)
	for position := uint8(0); position < oldSize; position++ {
		if position == leaver {
			continue
		}
		mine, err := plan.FoldDeltasFor(position, localViews[position])
		if err != nil {
			t.Fatal(err)
		}
		for _, delta := range mine {
			if delta.Target.Contains(newPosition) {
				deltas = append(deltas, delta)
			}
		}
	}
	var substitute RSSGroupMask
	found := false
	for group := range all {
		if group != fold.Source && group != fold.Target && group.Contains(newPosition) {
			substitute = group
			found = true
			break
		}
	}
	if !found {
		t.Fatal("fixture invariant: expected an alternate source group")
	}
	for i := range deltas {
		if deltas[i].Target == fold.Target {
			deltas[i].Source = substitute
			deltas[i].Component = all[substitute]
		}
	}

	if _, err := plan.AssembleLocalComponents(newPosition, localViews[oldPosition], deltas); err == nil {
		t.Fatal("AssembleLocalComponents accepted a delta whose source does not match the planned fold source")
	}
}
