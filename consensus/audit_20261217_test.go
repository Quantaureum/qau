// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Removing a validator must rewrite ValidatorIndex on stored attestations as
// well as the index-keyed maps; otherwise tryUpdateFinality attributes a stale
// index's vote to the validator that shifted into that position.
func TestAudit_RemoveValidatorRemapsStoredAttestationIndices(t *testing.T) {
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
	att0 := &Attestation{Slot: 7, ValidatorIndex: 0}
	att1 := &Attestation{Slot: 7, ValidatorIndex: 1}
	att2 := &Attestation{Slot: 7, ValidatorIndex: 2}
	q := &QPOS{
		validators:            vs,
		validatorAttestations: map[int]map[uint64]*Attestation{0: {7: att0}, 1: {7: att1}, 2: {7: att2}},
		attestations:          map[uint64][]*Attestation{7: {att0, att1, att2}},
	}
	if !q.RemoveStakingValidator(a1) {
		t.Fatal("RemoveStakingValidator(a1) returned false")
	}
	list := q.attestations[7]
	if len(list) != 2 {
		t.Fatalf("stored attestations = %d, want 2 (removed validator's vote dropped)", len(list))
	}
	if list[0].ValidatorIndex != 0 || list[1].ValidatorIndex != 1 {
		t.Fatalf("indices = [%d %d], want [0 1]", list[0].ValidatorIndex, list[1].ValidatorIndex)
	}
	if att2.ValidatorIndex != 1 {
		t.Fatalf("shifted validator's attestation index = %d, want 1", att2.ValidatorIndex)
	}
	if _, ok := q.validatorAttestations[2]; ok {
		t.Fatal("stale attestation history key 2 left behind")
	}
	if q.validatorAttestations[1][7] == nil || q.validatorAttestations[1][7].ValidatorIndex != 1 {
		t.Fatal("shifted attestation history not remapped to index 1")
	}
}
