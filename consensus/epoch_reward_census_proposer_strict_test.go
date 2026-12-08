// Quantaureum Node source, version 1.0.0.
package consensus

// CENSUS-PROP-STRICT (audit R7) regression: the proposer table carried in the
// epoch-boundary census is the committed, cross-node evidence for proposer
// rewards. A slot ABSENT from that table must never be credited to the
// zero-valued index: the map lookup's zero value is not "the proposer of this
// slot", it is the canonical validator at position 0, which may not even have
// proposed that slot. Crediting it silently misdirects the reward and erases
// the evidence of an incomplete or censored census.
//
// The consumer therefore fails closed when the table is authoritative
// (non-nil): the slot is skipped, its share of the proposer pool is not
// issued, and the anomaly is recorded on the QPOS.
//
// Gate semantics: the canonical-order activation epoch governs INDEX-DOMAIN
// translation (CanonicalizeCensusIndices), not census integrity. A missing
// entry is malformed evidence under both regimes, so the fail-closed rule
// applies with the canonical-order gate on and off; the gate-off path stays
// byte-identical for well-formed (entry-present) payloads. A nil proposer
// table keeps the legacy local-derivation fallback unchanged.
//
// CENSUS-PROP-STRICT activation gate (see epoch_rewards_census.go): the
// fail-closed handling itself is gated by
// EpochRewardsCensusPropStrictActivationEpoch — epochs below it keep the
// legacy lenient semantics (missing entry resolves to the zero value) so
// from-zero replay of chain history reproduces the canonical roots. Tests
// that assert the fail-closed behavior arm the gate explicitly; the
// default-disabled and boundary semantics are pinned in
// epoch_reward_census_prop_strict_gate_test.go.

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/quantaureum/qau/types"
)

// capc_census returns a canonical-domain epoch-1 census: V1..V3 (canonical
// indices 0..2) attest at slots 32..34 and each of them proposed their own
// slot. The proposer table covers every attested slot; callers that want to
// model a missing entry remove one.
func capc_census() ([]*Attestation, map[uint64]int) {
	checkpoint := func(epoch uint64, root byte) AttestationCheckpoint {
		return AttestationCheckpoint{Epoch: epoch, Root: types.Hash{root}}
	}
	atts := []*Attestation{
		{Slot: 32, BeaconBlockRoot: types.Hash{0x01},
			Source: checkpoint(0, 0x11), Target: checkpoint(1, 0x22),
			ValidatorIndex: 0, Signature: []byte{0xAA, 0x01}, KeyVersion: 1},
		{Slot: 33, BeaconBlockRoot: types.Hash{0x02},
			Source: checkpoint(0, 0x11), Target: checkpoint(1, 0x22),
			ValidatorIndex: 1, Signature: []byte{0xAA, 0x02}, KeyVersion: 1},
		{Slot: 34, BeaconBlockRoot: types.Hash{0x03},
			Source: checkpoint(0, 0x11), Target: checkpoint(1, 0x22),
			ValidatorIndex: 2, Signature: []byte{0xAA, 0x03}, KeyVersion: 1},
	}
	return atts, map[uint64]int{32: 0, 33: 1, 34: 2}
}

// capc_sortedQPOS builds a three-validator set whose live insertion order IS
// the address-sorted (canonical) order, so the census indices used below are
// unambiguous in both index domains.
func capc_sortedQPOS(t *testing.T) *QPOS {
	t.Helper()
	return m4f4_qposWithOrder(t, []*Validator{
		m4f4_validator(m4f4V1, 3000),
		m4f4_validator(m4f4V2, 2000),
		m4f4_validator(m4f4V3, 1000),
	})
}

// capc_sum adds a reward map's amounts (nil entries count as zero).
func capc_sum(m map[int]*big.Int) *big.Int {
	total := big.NewInt(0)
	for _, v := range m {
		if v != nil {
			total.Add(total, v)
		}
	}
	return total
}

// capc_pool recovers the epoch's FULL proposer pool from the attester
// rewards. The EM-2 split keeps 56/64 for the attester and contributes 8/64
// to the pool, both exact (base rewards are 64-divisible wei), so
// contribution = attesterShare/7 for every attester and the full pool is the
// attester total divided by 7.
func capc_pool(attesterRewards map[int]*big.Int) *big.Int {
	return new(big.Int).Div(capc_sum(attesterRewards), big.NewInt(7))
}

// TestCensusProposerPresentCreditsCommittedIndex pins the unchanged normal
// path: every attested slot with a table entry is credited to exactly that
// index and the full proposer pool is distributed.
func TestCensusProposerPresentCreditsCommittedIndex(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)

	q := capc_sortedQPOS(t)
	atts, proposers := capc_census()
	rewards := q.ComputeEpochRewardsFromCensus(1, atts, proposers)

	for idx := 0; idx < 3; idx++ {
		amount := rewards.ProposerRewards[idx]
		if amount == nil || amount.Sign() <= 0 {
			t.Fatalf("committed proposer index %d was not paid (map=%v)", idx, rewards.ProposerRewards)
		}
	}
	attesterTotal := capc_sum(rewards.AttesterRewards)
	issued := new(big.Int).Sub(rewards.TotalRewards, attesterTotal)
	if issued.Cmp(capc_sum(rewards.ProposerRewards)) != 0 {
		t.Fatalf("proposer pool not fully distributed: TotalRewards-Attester=%s ProposerRewards=%s",
			issued, capc_sum(rewards.ProposerRewards))
	}
	if issued.Cmp(capc_pool(rewards.AttesterRewards)) != 0 {
		t.Fatalf("issued proposer total %s != expected pool %s", issued, capc_pool(rewards.AttesterRewards))
	}
	if n := q.CensusProposerAnomalyCount(); n != 0 {
		t.Fatalf("well-formed census recorded %d anomaly(ies)", n)
	}
}

// TestCensusProposerMissingEntryFailsClosed is the audit regression: with a
// NON-NIL but empty proposer table (what DeserializeAttestationCensus returns
// for a boundary header whose table omits the attested slot), the old code
// read the map zero value and paid canonical index 0. The fixed code pays
// nobody, issues no proposer share, and records exactly one anomaly.
//
// It runs with the canonical-order gate both off and on: a missing entry is
// malformed evidence in either index domain. The CENSUS-PROP-STRICT
// activation gate is armed (activation 1, epoch 1) — the lenient
// default-off semantics are pinned separately in the gate test file.
func TestCensusProposerMissingEntryFailsClosed(t *testing.T) {
	SetEpochRewardsCensusPropStrictActivation(1)
	defer SetEpochRewardsCensusPropStrictActivation(0)
	for _, activation := range []uint64{0, 1} {
		t.Run(map[uint64]string{0: "gate-off", 1: "gate-on"}[activation], func(t *testing.T) {
			SetEpochRewardsCanonicalOrderActivation(activation)
			defer SetEpochRewardsCanonicalOrderActivation(0)

			q := capc_sortedQPOS(t)
			atts, _ := capc_census()
			atts = atts[:1] // only slot 32 (attested by canonical index 0) remains

			rewards := q.ComputeEpochRewardsFromCensus(1, atts, map[uint64]int{})

			if _, paid := rewards.ProposerRewards[0]; paid {
				t.Fatalf("missing proposer entry credited canonical index 0: %v", rewards.ProposerRewards)
			}
			if len(rewards.ProposerRewards) != 0 {
				t.Fatalf("missing proposer entry produced credits: %v", rewards.ProposerRewards)
			}
			if attesterTotal := capc_sum(rewards.AttesterRewards); rewards.TotalRewards.Cmp(attesterTotal) != 0 {
				t.Fatalf("TotalRewards %s must contain only the attester share %s (proposer share voided)",
					rewards.TotalRewards, attesterTotal)
			}
			if n := q.CensusProposerAnomalyCount(); n != 1 {
				t.Fatalf("anomaly count = %d, want 1", n)
			}
		})
	}
}

// TestCensusProposerMissingEntryNotRedirectedToZero models a partial table:
// slots 33 and 34 are attested but only slot 34's proposer (index 2) is
// committed. Slot 33 must not be credited to index 0 (the pre-fix behavior),
// and its share of the pool must not be redistributed to index 2 — the
// unverifiable share is voided.
func TestCensusProposerMissingEntryNotRedirectedToZero(t *testing.T) {
	SetEpochRewardsCensusPropStrictActivation(1)
	defer SetEpochRewardsCensusPropStrictActivation(0)
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)

	q := capc_sortedQPOS(t)
	atts, proposers := capc_census()
	atts = atts[1:] // slots 33 (index 1) and 34 (index 2)
	partial := map[uint64]int{34: proposers[34]}

	rewards := q.ComputeEpochRewardsFromCensus(1, atts, partial)

	if _, paid := rewards.ProposerRewards[0]; paid {
		t.Fatalf("missing slot-33 entry credited canonical index 0: %v", rewards.ProposerRewards)
	}
	if _, paid := rewards.ProposerRewards[1]; paid {
		t.Fatalf("unverifiable slot-33 proposer was credited: %v", rewards.ProposerRewards)
	}
	amount := rewards.ProposerRewards[2]
	if amount == nil || amount.Sign() <= 0 {
		t.Fatalf("committed slot-34 proposer (index 2) was not paid: %v", rewards.ProposerRewards)
	}

	// Half the two-slot pool belongs to slot 34; the missing slot's half is
	// voided, so exactly pool/2 (+ the odd-wei remainder) is issued.
	fullPool := capc_pool(rewards.AttesterRewards)
	want := new(big.Int).Div(fullPool, big.NewInt(2))
	want.Add(want, new(big.Int).Mod(fullPool, big.NewInt(2)))
	if amount.Cmp(want) != 0 {
		t.Fatalf("issued proposer reward = %s, want %s (pool %s split over two attested slots, missing share voided)",
			amount, want, fullPool)
	}
	if n := q.CensusProposerAnomalyCount(); n != 1 {
		t.Fatalf("anomaly count = %d, want 1", n)
	}
}

// TestCensusProposerNilTableKeepsLegacyLocalDerivation pins that a nil
// proposer table (pre-R59/legacy callers) keeps the documented local
// derivation fallback: proposer rewards are still paid, nothing is treated as
// an anomaly, and the pool is fully distributed.
func TestCensusProposerNilTableKeepsLegacyLocalDerivation(t *testing.T) {
	SetEpochRewardsCanonicalOrderActivation(1)
	defer SetEpochRewardsCanonicalOrderActivation(0)

	q := capc_sortedQPOS(t)
	atts, _ := capc_census()
	rewards := q.ComputeEpochRewardsFromCensus(1, atts, nil)

	if len(rewards.ProposerRewards) == 0 {
		t.Fatal("nil proposer table must keep the legacy local derivation (no proposer rewards paid)")
	}
	issued := new(big.Int).Sub(rewards.TotalRewards, capc_sum(rewards.AttesterRewards))
	if issued.Cmp(capc_sum(rewards.ProposerRewards)) != 0 {
		t.Fatalf("legacy path must distribute the full pool: issued=%s credited=%s",
			issued, capc_sum(rewards.ProposerRewards))
	}
	if n := q.CensusProposerAnomalyCount(); n != 0 {
		t.Fatalf("nil proposer table recorded %d anomaly(ies), want 0 (legacy path)", n)
	}
}

// TestCensusProposerGateOffWellFormedIsUnchanged pins the activation gate's
// inertness requirement for well-formed payloads: on a node whose live order
// is already canonical, the same complete census yields byte-identical
// rewards with the gate off and on.
func TestCensusProposerGateOffWellFormedIsUnchanged(t *testing.T) {
	q := capc_sortedQPOS(t)
	atts, proposers := capc_census()

	SetEpochRewardsCanonicalOrderActivation(1)
	gateOn := q.ComputeEpochRewardsFromCensus(1, atts, proposers)
	SetEpochRewardsCanonicalOrderActivation(0)
	defer SetEpochRewardsCanonicalOrderActivation(0)
	gateOff := q.ComputeEpochRewardsFromCensus(1, atts, proposers)

	if !reflect.DeepEqual(gateOn, gateOff) {
		t.Fatalf("well-formed census changed across the activation gate:\ngate-on=%+v\ngate-off=%+v", gateOn, gateOff)
	}
}
