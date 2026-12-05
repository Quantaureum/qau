// Quantaureum Node source, version 1.0.0.
package consensus

// M4-F4 follow-up (R39): the slashed set must be consulted in the SAME index
// domain as the validator slice the reward formula iterates.
//
// QPOS.slashedValidators is keyed by LIVE insertion position (SlashValidator
// and the investigation path store the index they resolved against
// q.validators), while computeEpochRewardsUnlocked resolves the validator
// slice through CanonicalRewardValidators once the canonical order is active.
// Before this fix the formula indexed the live-keyed map with CANONICAL
// positions: with a node whose live order differs from the address-sorted
// order, the slashed entry excluded the WRONG validator from TotalStake /
// attester rewards and the slashed validator itself was still paid. Two nodes
// holding the same membership in different orders therefore derived different
// reward maps from the same census — the M4 state-root divergence.
//
// The fixture uses live order [V2, V3, V1] (V1 appended last by the live
// staking path) and slashes V1: its live index is 2 but its canonical index
// is 0. Pre-fix, key 2 (V1's live position) names canonical position 2 —
// V3 — so V3 loses its attester reward while slashed V1 collects both the
// attester and the proposer reward.

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/quantaureum/qau/types"
)

// m4s_canonicalCensus returns a census in the CANONICAL index domain
// (V1=0, V2=1, V3=2): V2, V3 and V1 all attested, V1 (slashed) proposed
// slot 32, V2 proposed slot 33 and V3 proposed slot 34.
func m4s_canonicalCensus() ([]*Attestation, map[uint64]int) {
	checkpoint := func(epoch uint64, root byte) AttestationCheckpoint {
		return AttestationCheckpoint{Epoch: epoch, Root: types.Hash{root}}
	}
	atts := []*Attestation{
		{Slot: 32, BeaconBlockRoot: types.Hash{0x01},
			Source: checkpoint(0, 0x11), Target: checkpoint(1, 0x22),
			ValidatorIndex: 1, Signature: []byte{0xDE, 0xAD, 0x02}, KeyVersion: 1},
		{Slot: 33, BeaconBlockRoot: types.Hash{0x02},
			Source: checkpoint(0, 0x11), Target: checkpoint(1, 0x22),
			ValidatorIndex: 2, Signature: []byte{0xDE, 0xAD, 0x03}, KeyVersion: 1},
		{Slot: 34, BeaconBlockRoot: types.Hash{0x03},
			Source: checkpoint(0, 0x11), Target: checkpoint(1, 0x22),
			ValidatorIndex: 0, Signature: []byte{0xDE, 0xAD, 0x01}, KeyVersion: 1},
	}
	return atts, map[uint64]int{32: 0, 33: 1, 34: 2}
}

// m4s_unslashableStake is the exact TotalStake expected after V1's slash:
// V2 (2000 QAU) + V3 (1000 QAU), V1 (3000 QAU) excluded.
func m4s_unslashableStake() *big.Int {
	total := new(big.Int).Mul(big.NewInt(2000), wei)
	return total.Add(total, new(big.Int).Mul(big.NewInt(1000), wei))
}

// TestM4F4_SlashedSetResolvedInCanonicalDomain is the regression: a slashed
// validator whose live position differs from its canonical position must be
// excluded at the canonical position — and no innocent validator may inherit
// the exclusion.
func TestM4F4_SlashedSetResolvedInCanonicalDomain(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)

	// Live insertion order [V2, V3, V1]: V1 is live index 2, canonical index 0.
	liveQ := m4f4_qposWithOrder(t, []*Validator{
		m4f4_validator(m4f4V2, 2000),
		m4f4_validator(m4f4V3, 1000),
		m4f4_validator(m4f4V1, 3000),
	})
	// SlashValidator stores the LIVE index; mirror that domain exactly. Keep
	// the validator Active so the slashed exclusion is observable in
	// TotalStake (an inactive validator is already skipped there).
	liveQ.slashedValidators[2] = &SlashedEntry{Epoch: 1}

	// A node rebuilt in sorted order holds the same membership; its slashed
	// entry is keyed by V1's canonical/live index 0.
	sortedQ := m4f4_qposWithOrder(t, []*Validator{
		m4f4_validator(m4f4V1, 3000),
		m4f4_validator(m4f4V2, 2000),
		m4f4_validator(m4f4V3, 1000),
	})
	sortedQ.slashedValidators[0] = &SlashedEntry{Epoch: 1}

	atts, proposers := m4s_canonicalCensus()

	views := make(map[string]map[types.Address]*big.Int)
	for _, tc := range []struct {
		name string
		q    *QPOS
	}{{"live order", liveQ}, {"sorted order", sortedQ}} {
		rewards := tc.q.ComputeEpochRewardsFromCensus(1, atts, proposers)

		// Each node resolves indices through its own canonical order; with the
		// same membership that order is identical, so addrOf is stable across
		// the two views.
		targets := CanonicalRewardValidators(1, tc.q.GetValidatorSet().Validators())
		addrOf := func(idx int) types.Address {
			if idx < 0 || idx >= len(targets) {
				t.Fatalf("%s: reward index %d out of range (have %d targets)", tc.name, idx, len(targets))
			}
			return targets[idx].Address
		}

		// TotalStake excludes the SLASHED validator and nothing else.
		if rewards.TotalStake.Cmp(m4s_unslashableStake()) != 0 {
			t.Fatalf("%s: TotalStake = %s, want %s (slashed V1 excluded, V2+V3 included)",
				tc.name, rewards.TotalStake, m4s_unslashableStake())
		}

		// Slashed V1 must collect NO attester and NO proposer reward.
		if _, paid := rewards.AttesterRewards[0]; paid {
			t.Fatalf("%s: slashed validator at canonical index 0 was paid an attester reward: %v",
				tc.name, rewards.AttesterRewards)
		}
		if _, paid := rewards.ProposerRewards[0]; paid {
			t.Fatalf("%s: slashed validator at canonical index 0 was paid a proposer reward: %v",
				tc.name, rewards.ProposerRewards)
		}

		// The innocent attesters V2 (canonical 1) and V3 (canonical 2) must
		// still be paid; pre-fix V3 was excluded because its canonical index
		// collided with V1's live index.
		for _, idx := range []int{1, 2} {
			amount := rewards.AttesterRewards[idx]
			if amount == nil || amount.Sign() <= 0 {
				t.Fatalf("%s: innocuous attester at canonical index %d was not paid (map=%v)",
					tc.name, idx, rewards.AttesterRewards)
			}
		}
		if rewards.AttesterRewards[1].Cmp(rewards.AttesterRewards[2]) <= 0 {
			t.Fatalf("%s: V2 (stake 2000) reward %s must exceed V3 (stake 1000) reward %s",
				tc.name, rewards.AttesterRewards[1], rewards.AttesterRewards[2])
		}

		// Both non-slashed proposers are credited; the pool must be fully
		// distributed between them.
		for _, idx := range []int{1, 2} {
			amount := rewards.ProposerRewards[idx]
			if amount == nil || amount.Sign() <= 0 {
				t.Fatalf("%s: proposer at canonical index %d was not paid (map=%v)",
					tc.name, idx, rewards.ProposerRewards)
			}
		}

		byAddr := make(map[types.Address]*big.Int, len(rewards.AttesterRewards)+len(rewards.ProposerRewards))
		for idx, amount := range rewards.AttesterRewards {
			byAddr[addrOf(idx)] = new(big.Int).Set(amount)
		}
		for idx, amount := range rewards.ProposerRewards {
			addr := addrOf(idx)
			if byAddr[addr] == nil {
				byAddr[addr] = big.NewInt(0)
			}
			byAddr[addr].Add(byAddr[addr], amount)
		}
		for idx := range rewards.Penalties {
			t.Fatalf("%s: unexpected inactivity penalty at canonical index %d (all active validators attested): %v",
				tc.name, idx, rewards.Penalties)
		}
		views[tc.name] = byAddr
	}

	if !reflect.DeepEqual(views["live order"], views["sorted order"]) {
		t.Fatalf("credited rewards diverge across insertion orders:\nlive=%v\nsorted=%v",
			views["live order"], views["sorted order"])
	}
	if _, paid := views["live order"][m4f4V1]; paid {
		t.Fatalf("slashed validator V1 was credited: %v", views["live order"])
	}
}
