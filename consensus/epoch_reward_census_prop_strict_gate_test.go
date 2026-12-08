// Quantaureum Node source, version 1.0.0.
package consensus

// CENSUS-PROP-STRICT activation gate regression: the strict fail-closed
// handling of an entry-less attested slot CHANGES epoch-boundary reward
// arithmetic, so it must never apply to epochs below its activation —
// otherwise a node replaying chain history from genesis derives a different
// root at the first historical boundary whose census carries an entry-less
// slot and deterministically diverges from the canonical chain.
//
// These tests pin the three gate properties:
//
//  1. default (activation 0): the legacy lenient semantics run for EVERY
//     epoch — a missing entry resolves to the zero value exactly as the
//     pre-strict single-result map lookup did (credited to canonical index 0,
//     denominator counts only credited slots, no anomaly recorded);
//  2. below the activation: the legacy path is byte-identical to the
//     zero-value map lookup (a census with a missing entry yields DeepEqual
//     rewards to one with the entry explicitly present as 0);
//  3. at the activation epoch (boundary): the strict semantics arm — the
//     entry-less slot is skipped, its pool share voided, the anomaly recorded.

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/quantaureum/qau/types"
)

// gate_censusForEpoch returns the canonical three-attestation census shape of
// capc_census, parameterized by epoch: V0..V2 attest at the first three slots
// of epoch and each proposed its own slot. proposers covers every attested
// slot; callers model an incomplete census by dropping or emptying entries.
func gate_censusForEpoch(epoch uint64) ([]*Attestation, map[uint64]int) {
	base := EpochStartSlot(epoch)
	checkpoint := func(e uint64, root byte) AttestationCheckpoint {
		return AttestationCheckpoint{Epoch: e, Root: types.Hash{root}}
	}
	atts := []*Attestation{
		{Slot: base, BeaconBlockRoot: types.Hash{0x01},
			Source: checkpoint(epoch-1, 0x11), Target: checkpoint(epoch, 0x22),
			ValidatorIndex: 0, Signature: []byte{0xAA, 0x01}, KeyVersion: 1},
		{Slot: base + 1, BeaconBlockRoot: types.Hash{0x02},
			Source: checkpoint(epoch-1, 0x11), Target: checkpoint(epoch, 0x22),
			ValidatorIndex: 1, Signature: []byte{0xAA, 0x02}, KeyVersion: 1},
		{Slot: base + 2, BeaconBlockRoot: types.Hash{0x03},
			Source: checkpoint(epoch-1, 0x11), Target: checkpoint(epoch, 0x22),
			ValidatorIndex: 2, Signature: []byte{0xAA, 0x03}, KeyVersion: 1},
	}
	return atts, map[uint64]int{base: 0, base + 1: 1, base + 2: 2}
}

// TestCensusPropStrictGateDefaultKeepsLegacyLenientSemantics pins the
// replay-safety property of the DEFAULT configuration: with the activation
// unset (0), an entry-less attested slot in ANY epoch — including epochs far
// above any coordinated activation a network would ever choose — derives the
// pre-strict arithmetic: canonical index 0 is credited the slot's share of
// the pool, the denominator counts only credited slots (the full pool is
// distributed), and no anomaly is recorded.
func TestCensusPropStrictGateDefaultKeepsLegacyLenientSemantics(t *testing.T) {
	SetEpochRewardsCensusPropStrictActivation(0)
	defer SetEpochRewardsCensusPropStrictActivation(0)

	q := capc_sortedQPOS(t)
	atts, _ := gate_censusForEpoch(100000)

	rewards := q.ComputeEpochRewardsFromCensus(100000, atts, map[uint64]int{})

	amount := rewards.ProposerRewards[0]
	if amount == nil || amount.Sign() <= 0 {
		t.Fatalf("default gate must keep legacy lenient semantics: missing entry must credit canonical index 0 (map=%v)", rewards.ProposerRewards)
	}
	if len(rewards.ProposerRewards) != 1 {
		t.Fatalf("legacy semantics credit only index 0, got map=%v", rewards.ProposerRewards)
	}
	fullPool := capc_pool(rewards.AttesterRewards)
	if amount.Cmp(fullPool) != 0 {
		t.Fatalf("legacy denominator counts only credited slots: index 0 must receive the full pool %s, got %s", fullPool, amount)
	}
	if n := q.CensusProposerAnomalyCount(); n != 0 {
		t.Fatalf("legacy semantics record no anomaly, got %d", n)
	}
}

// TestCensusPropStrictGateLegacyBelowActivationByteIdentical pins the
// byte-identical replay property: below the activation epoch, a census with a
// MISSING proposer entry and the same census with that entry EXPLICITLY
// present as 0 produce DeepEqual rewards — the exact arithmetic of the
// pre-strict single-result map lookup, where "absent" and "zero" were
// indistinguishable.
func TestCensusPropStrictGateLegacyBelowActivationByteIdentical(t *testing.T) {
	SetEpochRewardsCensusPropStrictActivation(2)
	defer SetEpochRewardsCensusPropStrictActivation(0)

	q := capc_sortedQPOS(t)
	atts, proposers := gate_censusForEpoch(1) // epoch 1 < activation 2 → legacy

	delete(proposers, EpochStartSlot(1))
	explicitZero := map[uint64]int{EpochStartSlot(1): 0, EpochStartSlot(1) + 1: 1, EpochStartSlot(1) + 2: 2}

	fromMissing := q.ComputeEpochRewardsFromCensus(1, atts, proposers)
	fromExplicitZero := q.ComputeEpochRewardsFromCensus(1, atts, explicitZero)

	if !reflect.DeepEqual(fromMissing, fromExplicitZero) {
		t.Fatalf("below the activation, a missing entry must be byte-identical to the zero-value map lookup:\nmissing=%+v\nexplicit=%+v", fromMissing, fromExplicitZero)
	}
	if amount := fromMissing.ProposerRewards[0]; amount == nil || amount.Sign() <= 0 {
		t.Fatalf("legacy lenient path must credit canonical index 0 for the missing entry (map=%v)", fromMissing.ProposerRewards)
	}
	if n := q.CensusProposerAnomalyCount(); n != 0 {
		t.Fatalf("legacy path records no anomaly, got %d", n)
	}
}

// TestCensusPropStrictGateArmsAtActivationEpoch pins the boundary: the SAME
// incomplete-census shape derives legacy (lenient, index 0 credited) below
// the activation epoch and strict (fail-closed, share voided, anomaly
// recorded) at the activation epoch itself.
func TestCensusPropStrictGateArmsAtActivationEpoch(t *testing.T) {
	SetEpochRewardsCensusPropStrictActivation(2)
	defer SetEpochRewardsCensusPropStrictActivation(0)

	q := capc_sortedQPOS(t)

	// Epoch 1 (below activation): only the last slot's entry survives — the
	// missing entries fall back to the zero value, so index 0 is credited and
	// the denominator counts every attested slot.
	atts1, proposers1 := gate_censusForEpoch(1)
	delete(proposers1, EpochStartSlot(1))
	delete(proposers1, EpochStartSlot(1)+1)
	legacy := q.ComputeEpochRewardsFromCensus(1, atts1, proposers1)
	if legacy.ProposerRewards[0] == nil || legacy.ProposerRewards[0].Sign() <= 0 {
		t.Fatalf("below activation: missing entries must credit canonical index 0 (map=%v)", legacy.ProposerRewards)
	}
	if n := q.CensusProposerAnomalyCount(); n != 0 {
		t.Fatalf("below activation: no anomaly recorded, got %d", n)
	}

	// Epoch 2 (AT activation): the same shape fails closed — the two
	// entry-less slots are skipped, their shares voided, and only the
	// committed slot-2 proposer is paid one third of the pool (plus the
	// odd-wei remainder).
	atts2, proposers2 := gate_censusForEpoch(2)
	delete(proposers2, EpochStartSlot(2))
	delete(proposers2, EpochStartSlot(2)+1)
	strict := q.ComputeEpochRewardsFromCensus(2, atts2, proposers2)

	if _, paid := strict.ProposerRewards[0]; paid {
		t.Fatalf("at activation: entry-less slot must not credit canonical index 0 (map=%v)", strict.ProposerRewards)
	}
	if _, paid := strict.ProposerRewards[1]; paid {
		t.Fatalf("at activation: entry-less slot must not be credited (map=%v)", strict.ProposerRewards)
	}
	amount := strict.ProposerRewards[2]
	if amount == nil || amount.Sign() <= 0 {
		t.Fatalf("at activation: committed slot proposer (index 2) must still be paid (map=%v)", strict.ProposerRewards)
	}
	fullPool := capc_pool(strict.AttesterRewards)
	want := new(big.Int).Div(fullPool, big.NewInt(3))
	want.Add(want, new(big.Int).Mod(fullPool, big.NewInt(3)))
	if amount.Cmp(want) != 0 {
		t.Fatalf("at activation: voided shares stay in the denominator — index 2 = %s, want %s (pool %s over 3 attested slots)", amount, want, fullPool)
	}
	if n := q.CensusProposerAnomalyCount(); n != 2 {
		t.Fatalf("at activation: exactly the two entry-less slots are recorded as anomalies, got %d", n)
	}
}
