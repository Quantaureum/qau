// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math"
	"testing"

	"github.com/quantaureum/qau/types"
)

// R118-ETH-LIVENESS regression tests (2026-12-21).
//
// Each test states the property it pins:
//   - a validator that attested in NONE of the evidence epochs is skipped by
//     proposer election from the activation epoch onward (legacy shuffle AND
//     weighted table AND census index path agree);
//   - missing one epoch inside the window does NOT exclude an honest
//     validator (the window is an all-missed rule);
//   - the gate fails open (byte-identical to legacy) when evidence is
//     unavailable, when everyone would be excluded, or below activation.

// r118AttestAllBut returns a provider whose evidence set for every epoch is
// the live validator list minus the address `dead`. A nil dead means every
// active validator attested.
func r118AttestAllBut(dead types.Address) AttestationLivenessProvider {
	return func(epoch uint64, live []ValidatorLivenessEntry) map[types.Address]struct{} {
		set := make(map[types.Address]struct{}, len(live))
		for _, v := range live {
			if dead != (types.Address{}) && v.Address == dead {
				continue
			}
			set[v.Address] = struct{}{}
		}
		return set
	}
}

// r118ScheduleEqual asserts that two QPOS instances elect the same proposer
// for every slot in [startSlot, startSlot+SlotsPerEpoch) and that both
// succeed.
func r118ScheduleEqual(t *testing.T, a, b *QPOS, startSlot uint64) {
	t.Helper()
	for slot := startSlot; slot < startSlot+SlotsPerEpoch; slot++ {
		pa, errA := a.GetProposerForSlot(slot)
		pb, errB := b.GetProposerForSlot(slot)
		if (errA != nil) != (errB != nil) {
			t.Fatalf("slot %d: error asymmetry %v vs %v", slot, errA, errB)
		}
		if pa == nil || pb == nil {
			t.Fatalf("slot %d: nil proposer (a=%v b=%v)", slot, pa == nil, pb == nil)
		}
		if pa.Address != pb.Address {
			t.Fatalf("slot %d: schedules diverged (%x vs %x)", slot, pa.Address[:4], pb.Address[:4])
		}
	}
}

// TestR118_LivenessExcludesDeadValidatorLegacy: below the gate the legacy
// shuffle elects the dead seat again (baseline); at/after the activation
// epoch no slot of the epoch is assigned to it, and the census-committed
// proposer index (GetProposerIndexForSlot) equals the elected proposer for
// every slot.
func TestR118_LivenessExcludesDeadValidatorLegacy(t *testing.T) {
	const activation = uint64(10)
	q := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	dead := q.validators.GetValidatorByIndex(3).Address
	q.SetProposerLivenessActivation(activation)
	q.SetAttestationLivenessProvider(r118AttestAllBut(dead))

	// Epoch 10-12: never the dead seat; census index matches the elected one.
	for epoch := activation; epoch < activation+3; epoch++ {
		base := epoch * SlotsPerEpoch
		for slot := base; slot < base+SlotsPerEpoch; slot++ {
			p, err := q.GetProposerForSlot(slot)
			if err != nil {
				t.Fatalf("epoch %d slot %d: %v", epoch, slot, err)
			}
			if p.Address == dead {
				t.Fatalf("epoch %d slot %d: liveness-excluded validator was elected", epoch, slot)
			}
			idx := q.GetProposerIndexForSlot(slot)
			want := q.validators.GetValidatorIndex(p.Address)
			if idx != want {
				t.Fatalf("epoch %d slot %d: census proposer index %d != elected index %d", epoch, slot, idx, want)
			}
		}
	}

	// Below the activation epoch the schedule is byte-identical to the gate
	// being disabled: the dead seat still owns its legacy share of slots.
	qOff := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	r118ScheduleEqual(t, q, qOff, (activation-1)*SlotsPerEpoch)
}

// TestR118_LivenessWindowIsAllMissedRule: a validator that attested in only
// ONE of the two evidence epochs is still considered live (missing a single
// epoch — restart, transient network blip — must not strip an honest
// validator's slots).
func TestR118_LivenessWindowIsAllMissedRule(t *testing.T) {
	const activation = uint64(10)
	dead := types.Address{4}

	q := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	q.SetProposerLivenessActivation(activation)
	q.SetAttestationLivenessProvider(func(epoch uint64, live []ValidatorLivenessEntry) map[types.Address]struct{} {
		set := make(map[types.Address]struct{}, len(live))
		for _, v := range live {
			// Epoch 8 (newest evidence): the seat missed it. Epoch 7 (older
			// evidence): it attested. The union over the window contains it.
			if epoch == activation-ProposerInactivityEvidenceLag && v.Address == dead {
				continue
			}
			set[v.Address] = struct{}{}
		}
		return set
	})
	qOff := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	r118ScheduleEqual(t, q, qOff, activation*SlotsPerEpoch)
}

// TestR118_LivenessFailOpen: no evidence (provider nil or returning nil),
// an empty census (everyone would be excluded), and the disabled gate all
// fall back to the legacy schedule byte-for-byte. Selection never dead-ends.
func TestR118_LivenessFailOpen(t *testing.T) {
	const activation = uint64(10)
	base := func() *QPOS {
		return r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	}
	qOff := base()

	t.Run("no-provider", func(t *testing.T) {
		q := base()
		q.SetProposerLivenessActivation(activation)
		r118ScheduleEqual(t, q, qOff, activation*SlotsPerEpoch)
	})

	t.Run("provider-nil-returns-nil", func(t *testing.T) {
		q := base()
		q.SetProposerLivenessActivation(activation)
		q.SetAttestationLivenessProvider(func(epoch uint64, live []ValidatorLivenessEntry) map[types.Address]struct{} {
			return nil
		})
		r118ScheduleEqual(t, q, qOff, activation*SlotsPerEpoch)
	})

	t.Run("empty-census-excludes-everyone", func(t *testing.T) {
		q := base()
		q.SetProposerLivenessActivation(activation)
		q.SetAttestationLivenessProvider(func(epoch uint64, live []ValidatorLivenessEntry) map[types.Address]struct{} {
			return map[types.Address]struct{}{}
		})
		r118ScheduleEqual(t, q, qOff, activation*SlotsPerEpoch)
	})

	t.Run("activation-zero-disabled", func(t *testing.T) {
		q := base()
		q.SetAttestationLivenessProvider(r118AttestAllBut(types.Address{4}))
		r118ScheduleEqual(t, q, qOff, activation*SlotsPerEpoch)
	})
}

// TestR118_LivenessPartialEvidence: when one of the two evidence epochs has
// no census (nil) but the other does, the available evidence is still used.
func TestR118_LivenessPartialEvidence(t *testing.T) {
	const activation = uint64(10)
	q := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	dead := q.validators.GetValidatorByIndex(3).Address
	q.SetProposerLivenessActivation(activation)
	q.SetAttestationLivenessProvider(func(epoch uint64, live []ValidatorLivenessEntry) map[types.Address]struct{} {
		if epoch == activation-ProposerInactivityEvidenceLag-1 {
			return nil // older evidence epoch missing its boundary census
		}
		return r118AttestAllBut(dead)(epoch, live)
	})
	for slot := activation * SlotsPerEpoch; slot < (activation+1)*SlotsPerEpoch; slot++ {
		p, err := q.GetProposerForSlot(slot)
		if err != nil {
			t.Fatalf("slot %d: %v", slot, err)
		}
		if p.Address == dead {
			t.Fatalf("slot %d: dead validator elected despite available evidence", slot)
		}
	}
}

// TestR118_LivenessWeightedAndCensus: with the R102 weighted regime active,
// the excluded validator carries zero proposer weight in the epoch table (a
// 99.9999%-stake dominant validator excluded by liveness loses every slot),
// and the census path commits the same proposer the block path elects.
func TestR118_LivenessWeightedAndCensus(t *testing.T) {
	const activation = uint64(8)
	q := r102NewQPOS(t, []int64{1000000, 1, 1, 1}, 0)
	heavy := q.validators.GetValidatorByIndex(0).Address
	q.SetProposerLivenessActivation(activation)
	q.SetAttestationLivenessProvider(r118AttestAllBut(heavy))

	for slot := activation * SlotsPerEpoch; slot < (activation+1)*SlotsPerEpoch; slot++ {
		p, err := q.GetProposerForSlot(slot)
		if err != nil {
			t.Fatalf("slot %d: %v", slot, err)
		}
		if p.Address == heavy {
			t.Fatalf("slot %d: liveness-excluded dominant validator was elected in weighted regime", slot)
		}
		idx := q.GetProposerIndexForSlot(slot)
		want := q.validators.GetValidatorIndex(p.Address)
		if idx != want {
			t.Fatalf("slot %d: census proposer index %d != elected index %d (weighted)", slot, idx, want)
		}
	}

	// Determinism across instances: a second QPOS with identical state and
	// provider must derive the identical schedule.
	q2 := r102NewQPOS(t, []int64{1000000, 1, 1, 1}, 0)
	q2.SetProposerLivenessActivation(activation)
	q2.SetAttestationLivenessProvider(r118AttestAllBut(heavy))
	r118ScheduleEqual(t, q, q2, activation*SlotsPerEpoch)
}

// TestR118_LivenessExcludedNeverPrimaryButAltStillFound: after excluding the
// validator the legacy shuffle picked first, the scan hands the slot to an
// eligible alternate (never returns an error, never picks a slashed seat).
func TestR118_LivenessExcludedNeverPrimaryButAltStillFound(t *testing.T) {
	q := r102NewQPOS(t, []int64{1000, 1000, 1000}, math.MaxUint64)
	// Legacy primary for epoch 4 slot 0 without the gate:
	qOff := r102NewQPOS(t, []int64{1000, 1000, 1000}, math.MaxUint64)
	primary, err := qOff.GetProposerForSlot(4 * SlotsPerEpoch)
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	q.SetProposerLivenessActivation(4)
	q.SetAttestationLivenessProvider(r118AttestAllBut(primary.Address))
	p, err := q.GetProposerForSlot(4 * SlotsPerEpoch)
	if err != nil {
		t.Fatalf("gated: %v", err)
	}
	if p.Address == primary.Address {
		t.Fatalf("excluded primary %x was still elected", primary.Address[:4])
	}
}

// TestR118c_SingleEvidenceMultiMissingFailsOpen pins the partial-evidence
// guard: when only ONE evidence epoch is available and its census is degraded
// (two or more active validators missing — e.g. a rolling restart plus a
// missed boundary slot), the gate fails open instead of stripping an honest
// validator of its slots for one or two epochs. The unambiguous single-missing
// case still excludes (see TestR118_LivenessPartialEvidence).
func TestR118c_SingleEvidenceMultiMissingFailsOpen(t *testing.T) {
	const activation = uint64(10)
	q := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	q.SetProposerLivenessActivation(activation)
	q.SetAttestationLivenessProvider(func(epoch uint64, live []ValidatorLivenessEntry) map[types.Address]struct{} {
		if epoch == activation-ProposerInactivityEvidenceLag {
			// Degraded census missing TWO active validators: live[2] and live[3].
			return map[types.Address]struct{}{
				live[0].Address: {},
				live[1].Address: {},
			}
		}
		return nil // older evidence epoch's boundary census missing
	})
	qOff := r102NewQPOS(t, []int64{1000, 1000, 1000, 1000}, math.MaxUint64)
	r118ScheduleEqual(t, q, qOff, activation*SlotsPerEpoch)
}
