// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for the 2026-12-15 audit finding: removing a validator
// shifted slice indices without remapping the index-keyed slashing,
// attestation and RANDAO state, so a slashed validator could re-enter clean
// and an honest validator could inherit its slash.
func TestAudit_RemoveValidatorRemapsIndexedState(t *testing.T) {
	a0 := types.Address{19: 1}
	a1 := types.Address{19: 2}
	a2 := types.Address{19: 3}
	vs, err := NewValidatorSet([]*Validator{
		{Address: a0, Stake: big.NewInt(100), Active: true},
		{Address: a1, Stake: big.NewInt(100), Active: true},
		{Address: a2, Stake: big.NewInt(100), Active: true},
	})
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q := &QPOS{
		validators:            vs,
		slashedValidators:     map[int]*SlashedEntry{2: {Permanent: true}},
		validatorAttestations: map[int]map[uint64]*Attestation{2: {7: {Slot: 7}}},
		randaoCommits:         map[uint64]map[int]types.Hash{5: {2: {0xAA}}},
	}
	if !q.RemoveStakingValidator(a1) {
		t.Fatal("RemoveStakingValidator(a1) returned false")
	}
	if idx := vs.GetValidatorIndex(a2); idx != 1 {
		t.Fatalf("a2 index = %d, want 1", idx)
	}
	entry, ok := q.slashedValidators[1]
	if !ok || entry == nil || !entry.Permanent {
		t.Fatalf("slash entry not remapped to index 1: %+v", q.slashedValidators)
	}
	if _, stale := q.slashedValidators[2]; stale {
		t.Fatalf("stale slash entry left at index 2")
	}
	if _, ok := q.validatorAttestations[1][7]; !ok {
		t.Fatalf("attestation history not remapped: %+v", q.validatorAttestations)
	}
	if _, ok := q.randaoCommits[5][1]; !ok {
		t.Fatalf("randao commit not remapped: %+v", q.randaoCommits)
	}

	// Removing the slashed validator remembers its address and blocks a
	// dust re-stake from re-admitting it at a fresh index.
	if !q.RemoveStakingValidator(a2) {
		t.Fatal("RemoveStakingValidator(a2) returned false")
	}
	if !q.permanentlySlashedAddrs[a2] {
		t.Fatal("permanently slashed address not retained after removal")
	}
	if q.AddStakingValidator(a2, big.NewInt(100)) {
		t.Fatal("permanently slashed validator re-admitted by AddStakingValidator")
	}
}
