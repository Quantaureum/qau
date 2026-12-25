package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpInactiveValidatorEarnsNoCensusReward(t *testing.T) {
	stake := new(big.Int).Mul(big.NewInt(1000), big.NewInt(1_000_000_000_000_000_000))
	validators := make([]*Validator, 4)
	for i := 0; i < 4; i++ {
		validators[i] = &Validator{
			Address:        types.Address{byte(i + 1)},
			Stake:          new(big.Int).Set(stake),
			Active:         true,
			PublicKeyBytes: []byte{byte(i + 1)},
		}
	}
	vs, err := NewValidatorSet(validators)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	// Deactivate validator 0 after construction (inactive validators are
	// filtered out of NewValidatorSet but remain in QPOS after deactivation).
	q.mu.Lock()
	q.validators.mu.Lock()
	q.validators.validators[0].Active = false
	q.validators.mu.Unlock()
	q.mu.Unlock()
	const epoch = uint64(1)
	slot := EpochStartSlot(epoch)
	atts := []*Attestation{
		{Slot: slot, BeaconBlockRoot: types.Hash{1}, Source: AttestationCheckpoint{Epoch: 0}, Target: AttestationCheckpoint{Epoch: 1}, ValidatorIndex: 0},
		{Slot: slot + 1, BeaconBlockRoot: types.Hash{2}, Source: AttestationCheckpoint{Epoch: 0}, Target: AttestationCheckpoint{Epoch: 1}, ValidatorIndex: 1},
	}
	rewards := q.ComputeEpochRewardsFromCensus(epoch, atts, nil)
	if _, paid := rewards.AttesterRewards[0]; paid {
		t.Fatal("inactive validator received a census attester reward")
	}
	if _, paid := rewards.AttesterRewards[1]; !paid {
		t.Fatal("active validator did not receive a census attester reward")
	}
	if rewards.ParticipatingStake.Cmp(stake) != 0 {
		t.Fatalf("participating stake = %s, want only active stake %s", rewards.ParticipatingStake.String(), stake.String())
	}
	if rewards.TotalStake.Cmp(new(big.Int).Mul(stake, big.NewInt(3))) != 0 {
		t.Fatalf("total stake = %s, want active stake sum", rewards.TotalStake.String())
	}
}
