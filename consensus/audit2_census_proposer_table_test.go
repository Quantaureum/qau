// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"sort"
	"strings"
	"testing"

	"github.com/quantaureum/qau/types"
)

// armCensusProposerVerifyGate enables both census signature verification and
// deterministic proposer-table binding for the test epoch.
func armCensusProposerVerifyGate(t *testing.T, epoch uint64) {
	t.Helper()
	prevVerify := EpochRewardsCensusVerifyActivation()
	prevProp := EpochRewardsCensusProposerVerifyActivation()
	SetEpochRewardsCensusVerifyActivation(epoch)
	SetEpochRewardsCensusProposerVerifyActivation(epoch)
	t.Cleanup(func() {
		SetEpochRewardsCensusVerifyActivation(prevVerify)
		SetEpochRewardsCensusProposerVerifyActivation(prevProp)
	})
}

// expectedCensusProposerTableForTest builds the honest table the producer
// commits: slot -> elected proposer index in the canonical reward domain.
func expectedCensusProposerTableForTest(t *testing.T, q *QPOS, epoch uint64, atts []*Attestation) map[uint64]int {
	t.Helper()
	live := q.GetValidatorSet().Validators()
	var canonicalIdx map[types.Address]int
	if EpochRewardsUseCanonicalOrder(epoch) {
		canonicalIdx = make(map[types.Address]int)
		for i, v := range CanonicalRewardValidators(epoch, live) {
			if v != nil {
				canonicalIdx[v.Address] = i
			}
		}
	}
	out := make(map[uint64]int, len(atts))
	for _, att := range atts {
		if att == nil {
			continue
		}
		idx := q.GetProposerIndexForSlot(att.Slot)
		if idx < 0 || idx >= len(live) || live[idx] == nil {
			t.Fatalf("slot %d: no elected proposer", att.Slot)
		}
		if canonicalIdx != nil {
			ci, ok := canonicalIdx[live[idx].Address]
			if !ok {
				t.Fatalf("slot %d: elected proposer missing from canonical set", att.Slot)
			}
			idx = ci
		}
		out[att.Slot] = idx
	}
	return out
}

func TestAudit2_CensusProposerTableElectionBinding(t *testing.T) {
	armCensusProposerVerifyGate(t, censusVerifyTestEpoch)
	q, kps := buildCensusVerifyQPOS(t)
	sourceRoot, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	atts := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, sourceRoot, targetRoot)
	honest := expectedCensusProposerTableForTest(t, q, censusVerifyTestEpoch, atts)

	if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, atts, honest); err != nil {
		t.Fatalf("honest elected-proposer table rejected: %v", err)
	}

	// Attack: map every attested slot to the attacker's index. Signatures
	// remain valid; only the proposer table lies.
	attackerIdx := 0
	if honest[atts[0].Slot] == attackerIdx {
		attackerIdx = 1
	}
	attack := make(map[uint64]int, len(honest))
	for slot := range honest {
		attack[slot] = attackerIdx
	}
	err := q.VerifyAttestationCensus(censusVerifyTestEpoch, atts, attack)
	if err == nil {
		t.Fatal("proposer table redirecting rewards was ACCEPTED under election binding")
	}
	if !strings.Contains(err.Error(), "does not match elected proposer") {
		// It is possible every slot on this random set elects attackerIdx;
		// in that case the attack table equals the honest table. Reject only
		// if the table actually differs from the honest election.
		differs := false
		for slot, idx := range honest {
			if attack[slot] != idx {
				differs = true
				break
			}
		}
		if !differs {
			t.Fatal("test fixture: attacker index elected for every attested slot")
		}
		t.Fatalf("unexpected error: %v", err)
	}

	// Producer-side filter applies the same predicate.
	keptAtts, keptProps := q.FilterVerifiableCensus(censusVerifyTestEpoch, atts, attack)
	if len(keptAtts) != len(atts) {
		t.Fatalf("filter dropped attester entries solely for a bad proposer table: got %d want %d", len(keptAtts), len(atts))
	}
	for slot, idx := range keptProps {
		if honest[slot] != idx {
			t.Fatalf("filter kept mismatched proposer entry slot=%d idx=%d want=%d", slot, idx, honest[slot])
		}
	}
	keptAtts, keptProps = q.FilterVerifiableCensus(censusVerifyTestEpoch, atts, honest)
	if len(keptAtts) != len(atts) || len(keptProps) != len(honest) {
		t.Fatalf("filter altered honest census: atts=%d/%d props=%d/%d", len(keptAtts), len(atts), len(keptProps), len(honest))
	}

	// Entries for slots outside the rewarded epoch are rejected outright.
	outOfEpoch := map[uint64]int{EpochStartSlot(censusVerifyTestEpoch+1) + 1: honest[atts[0].Slot]}
	if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, atts, outOfEpoch); err == nil {
		t.Fatal("proposer table entry for a slot outside the rewarded epoch was ACCEPTED")
	}
}

func TestAudit2_CensusProposerTableBindingDisabledByDefault(t *testing.T) {
	if EpochRewardsCensusProposerVerifyActivation() != 0 {
		t.Fatalf("precondition: proposer-table binding must default to 0, got %d", EpochRewardsCensusProposerVerifyActivation())
	}
	prevVerify := EpochRewardsCensusVerifyActivation()
	SetEpochRewardsCensusVerifyActivation(censusVerifyTestEpoch)
	t.Cleanup(func() { SetEpochRewardsCensusVerifyActivation(prevVerify) })

	q, kps := buildCensusVerifyQPOS(t)
	sourceRoot, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	atts := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, sourceRoot, targetRoot)
	// Legacy range-only semantics: an in-range index different from the
	// election is still accepted while the new gate is unarmed.
	legacy := make(map[uint64]int, len(atts))
	slots := make([]uint64, 0, len(atts))
	for _, att := range atts {
		slots = append(slots, att.Slot)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
	for _, slot := range slots {
		legacy[slot] = 0
	}
	if err := q.VerifyAttestationCensus(censusVerifyTestEpoch, atts, legacy); err != nil {
		t.Fatalf("legacy mode should accept range-only proposer table, got %v", err)
	}
}

func TestAudit2_CensusMissingProposerEntryVoidedUnderBinding(t *testing.T) {
	armCensusProposerVerifyGate(t, censusVerifyTestEpoch)
	q, kps := buildCensusVerifyQPOS(t)
	sourceRoot, targetRoot := setCensusVerifyEpochRoots(t, q, censusVerifyTestEpoch)
	atts := makeSignedCensusAttestations(t, q, kps, censusVerifyTestEpoch, sourceRoot, targetRoot)
	// Empty proposer table: under the election-binding gate a missing entry
	// must void the proposer share instead of falling back to canonical index 0.
	rewards := q.ComputeEpochRewardsFromCensus(censusVerifyTestEpoch, atts, map[uint64]int{})
	for idx, amount := range rewards.ProposerRewards {
		if amount != nil && amount.Sign() > 0 {
			t.Fatalf("missing proposer entry credited canonical index %d with %s", idx, amount)
		}
	}
}
